package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"hostops-agent/internal/config"
	"hostops-agent/internal/console"
	"hostops-agent/internal/shm"
)

const (
	reverseReadLimitBytes     = 32 * 1024 * 1024
	reverseRespChunkBytes     = 256 * 1024
	reverseWriteTimeout       = 30 * time.Second
	reverseDialTimeout        = 15 * time.Second
	reverseReadTimeout        = 90 * time.Second
	reverseWorkerDrainTimeout = 5 * time.Second
	reverseBodyQueueDepth     = 8
	reverseWSStreamDepth      = 128
	maxConcurrentTunnelHTTP   = 8
)

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func BuildReverseWSURL(serverURL string) (string, error) {
	trimmed := strings.TrimSpace(serverURL)
	if trimmed == "" {
		return "", fmt.Errorf("empty server_url")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported server_url scheme %q", u.Scheme)
	}
	basePath := strings.TrimRight(u.Path, "/")
	u.Path = basePath + "/api/v1/agent/connect"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func matchesNoProxy(targetHost, targetPort, noProxyRaw string) bool {
	if strings.TrimSpace(noProxyRaw) == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(targetHost))
	ip := net.ParseIP(host)
	for _, rawEntry := range strings.Split(noProxyRaw, ",") {
		entry := strings.ToLower(strings.TrimSpace(rawEntry))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if ip != nil {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		}
		entryHost := entry
		entryPort := ""
		if h, p, err := net.SplitHostPort(entry); err == nil {
			entryHost = h
			entryPort = p
		}
		if entryPort != "" && entryPort != targetPort {
			continue
		}
		trimmedDot := strings.TrimPrefix(entryHost, ".")
		if host == trimmedDot || strings.HasSuffix(host, "."+trimmedDot) {
			return true
		}
	}
	return false
}

func ResolveProxyURL(targetWSURL *url.URL, explicitProxy string) (*url.URL, error) {
	if trimmed := strings.TrimSpace(explicitProxy); trimmed != "" {
		return url.Parse(trimmed)
	}
	if targetWSURL == nil {
		return nil, nil
	}

	targetHost := targetWSURL.Hostname()
	if targetHost == "" {
		return nil, nil
	}
	if strings.EqualFold(targetHost, "localhost") {
		return nil, nil
	}
	if ip := net.ParseIP(targetHost); ip != nil && ip.IsLoopback() {
		return nil, nil
	}
	targetPort := targetWSURL.Port()
	if targetPort == "" {
		switch strings.ToLower(targetWSURL.Scheme) {
		case "https", "wss":
			targetPort = "443"
		default:
			targetPort = "80"
		}
	}
	if matchesNoProxy(targetHost, targetPort, firstEnv("NO_PROXY", "no_proxy")) {
		return nil, nil
	}

	scheme := strings.ToLower(targetWSURL.Scheme)
	var rawProxy string
	if scheme == "https" || scheme == "wss" {
		rawProxy = firstEnv("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
	} else {
		rawProxy = firstEnv("HTTP_PROXY", "http_proxy")
	}
	if rawProxy == "" {
		return nil, nil
	}
	if !strings.Contains(rawProxy, "://") {
		rawProxy = "http://" + rawProxy
	}
	return url.Parse(rawProxy)
}

func hostWithDefaultPort(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func dialViaProxy(ctx context.Context, proxyURL *url.URL, targetAddr string, proxyTLSConfig *tls.Config) (net.Conn, error) {
	proxyAddr := hostWithDefaultPort(proxyURL)
	rawConn, err := (&net.Dialer{Timeout: reverseDialTimeout}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}

	var conn net.Conn = rawConn
	if strings.EqualFold(proxyURL.Scheme, "https") {
		var tlsCfg *tls.Config
		if proxyTLSConfig != nil {
			tlsCfg = proxyTLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = proxyURL.Hostname()
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("proxy TLS handshake %s: %w", proxyAddr, err)
		}
		conn = tlsConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(reverseDialTimeout))
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		password, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write proxy CONNECT: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read proxy CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s rejected: %s", targetAddr, resp.Status)
	}

	return &bufferedConn{Conn: conn, r: br}, nil
}

type tunnelMessage struct {
	Type       string            `json:"type"`
	ID         string            `json:"id,omitempty"`
	TS         any               `json:"ts,omitempty"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	Query      string            `json:"query,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyB64    string            `json:"body_b64,omitempty"`
	StreamBody bool              `json:"stream_body,omitempty"`
	DataB64    string            `json:"data_b64,omitempty"`
	MsgType    string            `json:"msg_type,omitempty"`
	Data       string            `json:"data,omitempty"`
	Code       int               `json:"code,omitempty"`
	Reason     string            `json:"reason,omitempty"`
}

type tunnelResponseWriter struct {
	header http.Header
	status int
	buf    *shm.SpillBuffer
}

func newTunnelResponseWriter(store *shm.Store, spillThreshold int64) *tunnelResponseWriter {
	var sb *shm.SpillBuffer
	if store != nil {
		sb = store.NewSpillBuffer(spillThreshold)
	} else {
		sb = shm.NewMemoryOnlySpillBuffer(spillThreshold)
	}
	return &tunnelResponseWriter{
		header: make(http.Header),
		buf:    sb,
	}
}

func (w *tunnelResponseWriter) Header() http.Header {
	return w.header
}

func (w *tunnelResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.buf.Write(b)
}

func (w *tunnelResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *tunnelResponseWriter) Flush() {}

func (w *tunnelResponseWriter) Close() error {
	if w.buf != nil {
		return w.buf.Close()
	}
	return nil
}

type inFlightReqBody struct {
	pr        *io.PipeReader
	pw        *io.PipeWriter
	ch        chan []byte
	done      chan struct{}
	closeOnce sync.Once
	endOnce   sync.Once
}

func newInFlightReqBody() *inFlightReqBody {
	pr, pw := io.Pipe()
	b := &inFlightReqBody{
		pr:   pr,
		pw:   pw,
		ch:   make(chan []byte, reverseBodyQueueDepth),
		done: make(chan struct{}),
	}
	go b.pump()
	return b
}

func (b *inFlightReqBody) pump() {
	defer b.markDone()
	for chunk := range b.ch {
		if len(chunk) == 0 {
			continue
		}
		if _, err := b.pw.Write(chunk); err != nil {
			_ = b.pw.CloseWithError(err)
			return
		}
	}
	_ = b.pw.Close()
}

func (b *inFlightReqBody) markDone() {
	b.closeOnce.Do(func() {
		close(b.done)
	})
}

func (b *inFlightReqBody) push(chunk []byte, sessionDone <-chan struct{}) {
	select {
	case b.ch <- chunk:
	case <-b.done:
	case <-sessionDone:
	}
}

func (b *inFlightReqBody) finish() {
	b.endOnce.Do(func() {
		close(b.ch)
	})
}

func (b *inFlightReqBody) abort(err error) {
	b.markDone()
	_ = b.pw.CloseWithError(err)
}

type wsStreamFrame struct {
	msgType int
	data    []byte
}

type tunnelStreamConn struct {
	id       string
	rxCh     chan wsStreamFrame
	closedCh chan struct{}
	once     sync.Once
	sendFn   func(any) error
	onClose  func()
}

func newTunnelStreamConn(id string, sendFn func(any) error, onClose func()) *tunnelStreamConn {
	return &tunnelStreamConn{
		id:       id,
		rxCh:     make(chan wsStreamFrame, reverseWSStreamDepth),
		closedCh: make(chan struct{}),
		sendFn:   sendFn,
		onClose:  onClose,
	}
}

func (c *tunnelStreamConn) pushInbound(msgType int, data []byte) {
	select {
	case c.rxCh <- wsStreamFrame{msgType: msgType, data: data}:
	case <-c.closedCh:
	}
}

func (c *tunnelStreamConn) closeLocal() {
	c.once.Do(func() {
		close(c.closedCh)
		if c.onClose != nil {
			c.onClose()
		}
	})
}

func (c *tunnelStreamConn) ReadMessage() (int, []byte, error) {
	select {
	case frame := <-c.rxCh:
		return frame.msgType, frame.data, nil
	case <-c.closedCh:
		return 0, nil, io.EOF
	}
}

func (c *tunnelStreamConn) WriteMessage(msgType int, data []byte) error {
	select {
	case <-c.closedCh:
		return io.ErrClosedPipe
	default:
	}
	payload := map[string]any{
		"type": "ws_data",
		"id":   c.id,
	}
	if msgType == websocket.BinaryMessage {
		payload["msg_type"] = "binary"
		payload["data_b64"] = base64.StdEncoding.EncodeToString(data)
	} else {
		payload["msg_type"] = "text"
		payload["data"] = string(data)
	}
	return c.sendFn(payload)
}

func (c *tunnelStreamConn) Close() error {
	wasOpen := false
	c.once.Do(func() {
		wasOpen = true
		close(c.closedCh)
		if c.onClose != nil {
			c.onClose()
		}
	})
	if wasOpen {
		_ = c.sendFn(map[string]any{
			"type":   "ws_close",
			"id":     c.id,
			"code":   1000,
			"reason": "stream closed",
		})
	}
	return nil
}

// ReverseHealthSnapshot captures lock-free tunnel progress and connectivity state for the watchdog.
type ReverseHealthSnapshot struct {
	Connected       bool
	LastProgressAt  time.Time
	LastConnectedAt time.Time
	DisconnectedFor time.Duration
}

type ReverseClient struct {
	cfg                *config.Config
	agentSrv           *AgentServer
	ServerTLSConfig    *tls.Config
	ProxyTLSConfig     *tls.Config
	wg                 sync.WaitGroup
	startedAtNano      atomic.Int64
	lastProgressNano   atomic.Int64
	lastConnectedNano  atomic.Int64
	disconnectedAtNano atomic.Int64
	connected          atomic.Bool
}

func NewReverseClient(cfg *config.Config, agentSrv *AgentServer) *ReverseClient {
	nowNano := time.Now().UnixNano()
	rc := &ReverseClient{
		cfg:      cfg,
		agentSrv: agentSrv,
	}
	rc.startedAtNano.Store(nowNano)
	rc.lastProgressNano.Store(nowNano)
	rc.disconnectedAtNano.Store(nowNano)
	return rc
}

func (rc *ReverseClient) currentConfig() *config.Config {
	if rc.agentSrv != nil {
		if cfg := rc.agentSrv.Config(); cfg != nil {
			return cfg
		}
	}
	return rc.cfg
}

func (rc *ReverseClient) touchProgress() {
	rc.lastProgressNano.Store(time.Now().UnixNano())
}

func (rc *ReverseClient) markConnected(at time.Time) {
	ns := at.UnixNano()
	rc.connected.Store(true)
	rc.lastConnectedNano.Store(ns)
	rc.lastProgressNano.Store(ns)
	rc.disconnectedAtNano.Store(0)
}

func (rc *ReverseClient) markDisconnected() {
	nowNano := time.Now().UnixNano()
	if rc.connected.Swap(false) || rc.disconnectedAtNano.Load() == 0 {
		rc.disconnectedAtNano.Store(nowNano)
	}
	rc.lastProgressNano.Store(nowNano)
}

// HealthSnapshot returns the current lock-free reverse tunnel connectivity and liveness snapshot.
func (rc *ReverseClient) HealthSnapshot() ReverseHealthSnapshot {
	isConn := rc.connected.Load()
	snap := ReverseHealthSnapshot{
		Connected: isConn,
	}
	if prog := rc.lastProgressNano.Load(); prog > 0 {
		snap.LastProgressAt = time.Unix(0, prog)
	}
	if lc := rc.lastConnectedNano.Load(); lc > 0 {
		snap.LastConnectedAt = time.Unix(0, lc)
	}
	if !isConn {
		discNano := rc.disconnectedAtNano.Load()
		if discNano == 0 {
			discNano = rc.startedAtNano.Load()
		}
		if discNano > 0 {
			if dur := time.Since(time.Unix(0, discNano)); dur > 0 {
				snap.DisconnectedFor = dur
			}
		}
	}
	return snap
}

func (rc *ReverseClient) waitWithProgress(stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	const step = 15 * time.Second
	deadline := time.Now().Add(d)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			rc.touchProgress()
			return true
		}
		slice := remaining
		if slice > step {
			slice = step
		}
		timer := time.NewTimer(slice)
		select {
		case <-stopCh:
			timer.Stop()
			return false
		case <-timer.C:
			rc.touchProgress()
		}
	}
}

func (rc *ReverseClient) Wait() {
	rc.wg.Wait()
}

func (rc *ReverseClient) Run(stopCh <-chan struct{}) {
	rc.wg.Add(1)
	defer rc.wg.Done()

	cfg0 := rc.currentConfig()
	initial := cfg0.ReconnectInitialSec
	if initial <= 0 {
		initial = 1
	}
	maxSec := cfg0.ReconnectMaxSec
	if maxSec < initial {
		maxSec = initial
	}
	backoff := time.Duration(initial) * time.Second
	maxBackoff := time.Duration(maxSec) * time.Second

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		rc.touchProgress()
		connectedAt, err := rc.connectAndServe(stopCh)
		rc.markDisconnected()
		if err != nil {
			log.Printf("Reverse tunnel disconnected: %v", err)
		}

		select {
		case <-stopCh:
			return
		default:
		}

		cfgNow := rc.currentConfig()
		initNow := cfgNow.ReconnectInitialSec
		if initNow <= 0 {
			initNow = 1
		}
		maxNow := cfgNow.ReconnectMaxSec
		if maxNow < initNow {
			maxNow = initNow
		}
		maxBackoff = time.Duration(maxNow) * time.Second

		if !connectedAt.IsZero() && time.Since(connectedAt) >= 10*time.Second {
			backoff = time.Duration(initNow) * time.Second
		} else if backoff < time.Duration(initNow)*time.Second {
			backoff = time.Duration(initNow) * time.Second
		}

		jitter := time.Duration(rand.Int63n(int64(backoff/5 + 1)))
		wait := backoff + jitter
		if !rc.waitWithProgress(stopCh, wait) {
			return
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (rc *ReverseClient) buildDialer(cfg *config.Config, targetWSURL *url.URL) *websocket.Dialer {
	tlsVerify := cfg.EffectiveServerTLSVerify()

	var srvTLS *tls.Config
	if rc.ServerTLSConfig != nil {
		srvTLS = rc.ServerTLSConfig.Clone()
	} else {
		srvTLS = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !tlsVerify,
		}
	}

	var proxyTLS *tls.Config
	if rc.ProxyTLSConfig != nil {
		proxyTLS = rc.ProxyTLSConfig.Clone()
	} else if !tlsVerify {
		proxyTLS = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}
	}

	return &websocket.Dialer{
		HandshakeTimeout: reverseDialTimeout,
		TLSClientConfig:  srvTLS,
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			proxyURL, err := ResolveProxyURL(targetWSURL, cfg.ProxyURL)
			if err != nil {
				return nil, fmt.Errorf("resolve proxy: %w", err)
			}
			if proxyURL != nil {
				return dialViaProxy(ctx, proxyURL, addr, proxyTLS)
			}
			return (&net.Dialer{Timeout: reverseDialTimeout}).DialContext(ctx, network, addr)
		},
	}
}

func (rc *ReverseClient) connectAndServe(stopCh <-chan struct{}) (time.Time, error) {
	cfg := rc.currentConfig()
	wsURLStr, err := BuildReverseWSURL(cfg.ServerURL)
	if err != nil {
		return time.Time{}, err
	}
	targetWSURL, err := url.Parse(wsURLStr)
	if err != nil {
		return time.Time{}, err
	}

	headers := http.Header{}
	headers.Set("X-HostOps-Host-ID", cfg.HostID)
	headers.Set("Authorization", "Bearer "+cfg.APIToken)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), reverseDialTimeout)
	defer dialCancel()
	go func() {
		select {
		case <-stopCh:
			dialCancel()
		case <-dialCtx.Done():
		}
	}()

	rc.touchProgress()
	dialer := rc.buildDialer(cfg, targetWSURL)
	conn, resp, err := dialer.DialContext(dialCtx, wsURLStr, headers)
	if err != nil {
		if resp != nil {
			_ = resp.Body.Close()
			return time.Time{}, fmt.Errorf("dial %s (HTTP %d): %w", wsURLStr, resp.StatusCode, err)
		}
		return time.Time{}, fmt.Errorf("dial %s: %w", wsURLStr, err)
	}
	if resp != nil {
		_ = resp.Body.Close()
	}
	conn.SetReadLimit(reverseReadLimitBytes)
	_ = conn.SetReadDeadline(time.Now().Add(reverseReadTimeout))

	defaultPing := conn.PingHandler()
	conn.SetPingHandler(func(appData string) error {
		rc.touchProgress()
		_ = conn.SetReadDeadline(time.Now().Add(reverseReadTimeout))
		return defaultPing(appData)
	})
	conn.SetPongHandler(func(string) error {
		rc.touchProgress()
		_ = conn.SetReadDeadline(time.Now().Add(reverseReadTimeout))
		return nil
	})

	connectedAt := time.Now()
	rc.markConnected(connectedAt)
	log.Printf("Reverse tunnel established to %s (host_id=%s)", wsURLStr, cfg.HostID)

	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	sessionDone := make(chan struct{})
	var sessionOnce sync.Once
	closeSession := func() {
		sessionOnce.Do(func() {
			close(sessionDone)
			sessionCancel()
			_ = conn.Close()
		})
	}

	go func() {
		select {
		case <-stopCh:
			closeSession()
		case <-sessionDone:
		}
	}()

	var writeMu sync.Mutex
	sendJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(reverseWriteTimeout))
		return conn.WriteJSON(v)
	}

	var bodiesMu sync.Mutex
	inFlightBodies := make(map[string]*inFlightReqBody)
	var streamsMu sync.Mutex
	wsStreams := make(map[string]*tunnelStreamConn)
	var workerWG sync.WaitGroup
	httpSem := make(chan struct{}, maxConcurrentTunnelHTTP)

	// Consolidated teardown guarantees reverse-tunnel session closure and lock-free
	// stream termination occur before waiting for active workers, eliminating deadlocks
	// when WebSocket streams or HTTP bodies are still active on disconnect.
	defer func() {
		rc.markDisconnected()
		closeSession()

		bodiesMu.Lock()
		bodiesToAbort := make([]*inFlightReqBody, 0, len(inFlightBodies))
		for id, b := range inFlightBodies {
			delete(inFlightBodies, id)
			bodiesToAbort = append(bodiesToAbort, b)
		}
		bodiesMu.Unlock()
		for _, b := range bodiesToAbort {
			b.abort(errors.New("tunnel closed"))
		}

		streamsMu.Lock()
		streamsToClose := make([]*tunnelStreamConn, 0, len(wsStreams))
		for id, s := range wsStreams {
			delete(wsStreams, id)
			streamsToClose = append(streamsToClose, s)
		}
		streamsMu.Unlock()
		for _, s := range streamsToClose {
			s.closeLocal()
		}

		workersDone := make(chan struct{})
		go func() {
			workerWG.Wait()
			close(workersDone)
		}()
		select {
		case <-workersDone:
		case <-time.After(reverseWorkerDrainTimeout):
			log.Printf("Reverse tunnel cleanup timed out waiting for workers after %s", reverseWorkerDrainTimeout)
		}
		rc.touchProgress()
	}()

	for {
		rc.touchProgress()
		_ = conn.SetReadDeadline(time.Now().Add(reverseReadTimeout))
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return connectedAt, err
		}
		rc.touchProgress()
		var msg tunnelMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			log.Printf("Reverse tunnel: ignoring malformed frame: %v", err)
			continue
		}

		switch msg.Type {
		case "ping":
			_ = sendJSON(map[string]any{"type": "pong", "ts": msg.TS})

		case "http_req":
			var bodyReader io.Reader
			var reqBody *inFlightReqBody
			if msg.StreamBody {
				reqBody = newInFlightReqBody()
				bodiesMu.Lock()
				inFlightBodies[msg.ID] = reqBody
				bodiesMu.Unlock()
				bodyReader = reqBody.pr
			} else if msg.BodyB64 != "" {
				decoded, decErr := base64.StdEncoding.DecodeString(msg.BodyB64)
				if decErr != nil {
					_ = sendHTTPError(sendJSON, msg.ID, http.StatusBadRequest, "invalid base64 body")
					continue
				}
				bodyReader = bytes.NewReader(decoded)
			} else {
				bodyReader = http.NoBody
			}

			workerWG.Add(1)
			go func(m tunnelMessage, br io.Reader, rb *inFlightReqBody) {
				defer workerWG.Done()
				defer func() {
					if rb != nil {
						bodiesMu.Lock()
						delete(inFlightBodies, m.ID)
						bodiesMu.Unlock()
						rb.abort(io.ErrClosedPipe)
					}
				}()
				select {
				case httpSem <- struct{}{}:
				case <-sessionCtx.Done():
					return
				}
				defer func() { <-httpSem }()
				rc.handleTunnelHTTP(sessionCtx, m, br, sendJSON)
			}(msg, bodyReader, reqBody)

		case "http_req_chunk":
			bodiesMu.Lock()
			rb := inFlightBodies[msg.ID]
			bodiesMu.Unlock()
			if rb != nil && msg.DataB64 != "" {
				chunk, decErr := base64.StdEncoding.DecodeString(msg.DataB64)
				if decErr == nil {
					rb.push(chunk, sessionDone)
				}
			}

		case "http_req_end":
			bodiesMu.Lock()
			rb := inFlightBodies[msg.ID]
			delete(inFlightBodies, msg.ID)
			bodiesMu.Unlock()
			if rb != nil {
				rb.finish()
			}

		case "ws_open":
			rc.handleTunnelWSOpen(sessionCtx, msg, sendJSON, &streamsMu, wsStreams, &workerWG)

		case "ws_data":
			streamsMu.Lock()
			sc := wsStreams[msg.ID]
			streamsMu.Unlock()
			if sc != nil {
				if msg.MsgType == "binary" {
					if decoded, decErr := base64.StdEncoding.DecodeString(msg.DataB64); decErr == nil {
						sc.pushInbound(websocket.BinaryMessage, decoded)
					}
				} else {
					sc.pushInbound(websocket.TextMessage, []byte(msg.Data))
				}
			}

		case "ws_close":
			streamsMu.Lock()
			sc := wsStreams[msg.ID]
			delete(wsStreams, msg.ID)
			streamsMu.Unlock()
			if sc != nil {
				sc.closeLocal()
			}
		}
	}
}

func sendHTTPError(sendJSON func(any) error, reqID string, status int, message string) error {
	if err := sendJSON(map[string]any{
		"type":    "http_resp_start",
		"id":      reqID,
		"status":  status,
		"headers": map[string]string{"Content-Type": "text/plain; charset=utf-8"},
	}); err != nil {
		return err
	}
	if message != "" {
		if err := sendJSON(map[string]any{
			"type":     "http_resp_chunk",
			"id":       reqID,
			"data_b64": base64.StdEncoding.EncodeToString([]byte(message)),
		}); err != nil {
			return err
		}
	}
	return sendJSON(map[string]any{"type": "http_resp_end", "id": reqID})
}

func (rc *ReverseClient) handleTunnelHTTP(
	sessionCtx context.Context,
	msg tunnelMessage,
	body io.Reader,
	sendJSON func(any) error,
) {
	target := msg.Path
	if msg.Query != "" {
		target += "?" + msg.Query
	}
	req, err := http.NewRequestWithContext(sessionCtx, msg.Method, "http://reverse-agent.local"+target, body)
	if err != nil {
		_ = sendHTTPError(sendJSON, msg.ID, http.StatusBadRequest, err.Error())
		return
	}
	for k, v := range msg.Headers {
		req.Header.Set(k, v)
	}

	rec := newTunnelResponseWriter(rc.agentSrv.SHMStore(), rc.agentSrv.SpillThresholdBytes())
	defer rec.Close()
	rc.agentSrv.InternalHandler().ServeHTTP(rec, req)

	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	flatHeaders := make(map[string]string, len(rec.header))
	for k, vals := range rec.header {
		if len(vals) > 0 {
			flatHeaders[k] = strings.Join(vals, ", ")
		}
	}

	if err := sendJSON(map[string]any{
		"type":    "http_resp_start",
		"id":      msg.ID,
		"status":  status,
		"headers": flatHeaders,
	}); err != nil {
		return
	}

	reader, _, err := rec.buf.OpenReader()
	if err != nil {
		return
	}
	defer reader.Close()

	chunkBuf := make([]byte, reverseRespChunkBytes)
	for {
		n, rerr := reader.Read(chunkBuf)
		if n > 0 {
			if err := sendJSON(map[string]any{
				"type":     "http_resp_chunk",
				"id":       msg.ID,
				"data_b64": base64.StdEncoding.EncodeToString(chunkBuf[:n]),
			}); err != nil {
				return
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return
		}
	}

	_ = sendJSON(map[string]any{
		"type": "http_resp_end",
		"id":   msg.ID,
	})
}

func (rc *ReverseClient) handleTunnelWSOpen(
	sessionCtx context.Context,
	msg tunnelMessage,
	sendJSON func(any) error,
	streamsMu *sync.Mutex,
	wsStreams map[string]*tunnelStreamConn,
	workerWG *sync.WaitGroup,
) {
	q, _ := url.ParseQuery(msg.Query)

	sendWSError := func(status int, errMsg string) {
		_ = sendJSON(map[string]any{
			"type":   "ws_error",
			"id":     msg.ID,
			"status": status,
			"error":  errMsg,
		})
	}

	registerStream := func() *tunnelStreamConn {
		sc := newTunnelStreamConn(msg.ID, sendJSON, func() {
			streamsMu.Lock()
			delete(wsStreams, msg.ID)
			streamsMu.Unlock()
		})
		streamsMu.Lock()
		wsStreams[msg.ID] = sc
		streamsMu.Unlock()
		return sc
	}

	switch msg.Path {
	case "/api/v1/console":
		cols := parseConsoleDim(q.Get("cols"), 120)
		rows := parseConsoleDim(q.Get("rows"), 36)
		if strings.EqualFold(strings.TrimSpace(q.Get("protocol")), "mosh") {
			targetUser, status, err := rc.agentSrv.ConsoleHandler().ValidateMoshHostAccess(q.Get("user"))
			if err != nil {
				sendWSError(status, err.Error())
				return
			}
			req := console.MoshHostRequest{
				SessionID: q.Get("session_id"),
				LastSeq:   parseConsoleU64(q.Get("last_seq")),
				User:      targetUser,
				Cols:      cols,
				Rows:      rows,
			}
			sc := registerStream()
			if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
				sc.closeLocal()
				return
			}
			workerWG.Add(1)
			go func() {
				defer workerWG.Done()
				rc.agentSrv.ConsoleHandler().RunMoshHostSession(sc, req)
			}()
			return
		}
		targetUser, release, status, err := rc.agentSrv.ConsoleHandler().AcquireSession(q.Get("user"))
		if err != nil {
			sendWSError(status, err.Error())
			return
		}
		sc := registerStream()
		if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
			sc.closeLocal()
			release()
			return
		}
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			defer release()
			rc.agentSrv.ConsoleHandler().RunSession(sc, targetUser, cols, rows)
		}()

	case "/api/v1/docker/console":
		cols := parseConsoleDim(q.Get("cols"), 120)
		rows := parseConsoleDim(q.Get("rows"), 36)
		req := console.DockerExecRequest{
			ContainerID: q.Get("container_id"),
			Shell:       q.Get("shell"),
			User:        q.Get("user"),
			Cols:        cols,
			Rows:        rows,
		}
		if strings.EqualFold(strings.TrimSpace(q.Get("protocol")), "mosh") {
			validated, status, err := rc.agentSrv.ConsoleHandler().ValidateMoshDockerAccess(req)
			if err != nil {
				sendWSError(status, err.Error())
				return
			}
			sid := q.Get("session_id")
			lastSeq := parseConsoleU64(q.Get("last_seq"))
			sc := registerStream()
			if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
				sc.closeLocal()
				return
			}
			workerWG.Add(1)
			go func() {
				defer workerWG.Done()
				rc.agentSrv.ConsoleHandler().RunMoshDockerSession(sc, validated, sid, lastSeq)
			}()
			return
		}
		validated, release, status, err := rc.agentSrv.ConsoleHandler().AcquireDockerSession(req)
		if err != nil {
			sendWSError(status, err.Error())
			return
		}
		sc := registerStream()
		if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
			sc.closeLocal()
			release()
			return
		}
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			defer release()
			rc.agentSrv.ConsoleHandler().RunDockerSession(sc, validated)
		}()

	case "/api/v1/proxmox/console":
		vmid, _ := strconv.Atoi(strings.TrimSpace(q.Get("vmid")))
		cols := parseConsoleDim(q.Get("cols"), 120)
		rows := parseConsoleDim(q.Get("rows"), 36)
		req := console.ProxmoxConsoleRequest{
			GuestType:   q.Get("type"),
			VMID:        vmid,
			Mode:        q.Get("mode"),
			Shell:       q.Get("shell"),
			SerialIface: q.Get("iface"),
			Cols:        cols,
			Rows:        rows,
		}
		if strings.EqualFold(strings.TrimSpace(q.Get("protocol")), "mosh") {
			validated, status, err := rc.agentSrv.ConsoleHandler().ValidateMoshProxmoxAccess(req)
			if err != nil {
				sendWSError(status, err.Error())
				return
			}
			if !(validated.GuestType == "qemu" && validated.Mode == "vnc") {
				sid := q.Get("session_id")
				lastSeq := parseConsoleU64(q.Get("last_seq"))
				sc := registerStream()
				if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
					sc.closeLocal()
					return
				}
				workerWG.Add(1)
				go func() {
					defer workerWG.Done()
					rc.agentSrv.ConsoleHandler().RunMoshProxmoxSession(sc, validated, sid, lastSeq)
				}()
				return
			}
		}
		validated, release, status, err := rc.agentSrv.ConsoleHandler().AcquireProxmoxSession(req)
		if err != nil {
			sendWSError(status, err.Error())
			return
		}
		sc := registerStream()
		if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
			sc.closeLocal()
			release()
			return
		}
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			defer release()
			rc.agentSrv.ConsoleHandler().RunProxmoxSession(sc, validated)
		}()

	case "/api/v1/logs/tail":
		release, status, err := rc.agentSrv.AcquireLogTail()
		if err != nil {
			sendWSError(status, err.Error())
			return
		}
		sc := registerStream()
		if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
			sc.closeLocal()
			release()
			return
		}
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			defer release()
			rc.agentSrv.RunLogsTailConn(sessionCtx, sc, q)
		}()

	case "/api/v1/file-events/tail":
		release, status, err := rc.agentSrv.AcquireLogTail()
		if err != nil {
			sendWSError(status, err.Error())
			return
		}
		sc := registerStream()
		if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
			sc.closeLocal()
			release()
			return
		}
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			defer release()
			rc.agentSrv.RunFileEventsTailConn(sessionCtx, sc, q)
		}()

	case "/api/v1/traffic-monitor/tail":
		release, status, err := rc.agentSrv.AcquireLogTail()
		if err != nil {
			sendWSError(status, err.Error())
			return
		}
		sc := registerStream()
		if err := sendJSON(map[string]any{"type": "ws_opened", "id": msg.ID}); err != nil {
			sc.closeLocal()
			release()
			return
		}
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			defer release()
			rc.agentSrv.RunTrafficTailConn(sessionCtx, sc, q)
		}()

	default:
		sendWSError(http.StatusNotFound, fmt.Sprintf("unknown websocket path %q", msg.Path))
	}
}

func parseConsoleDim(raw string, def uint16) uint16 {
	if raw == "" {
		return def
	}
	v, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || v == 0 {
		return def
	}
	return uint16(v)
}

func parseConsoleU64(raw string) uint64 {
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0
	}
	return v
}
