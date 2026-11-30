package scanner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxScanPorts       = 30
	DefaultTimeoutSec  = 5
	MaxTimeoutSec      = 10
	MaxBannerReadBytes = 4096
	scanConcurrency    = 8
)

type PortSpec struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Hint  string `json:"hint,omitempty"`
}

type ScanRequest struct {
	TargetIP   string     `json:"target_ip"`
	Ports      []PortSpec `json:"ports"`
	TimeoutSec int        `json:"timeout_sec,omitempty"`
}

type TLSInfo struct {
	Present           bool     `json:"present"`
	Verified          bool     `json:"verified"`
	VerifyError       string   `json:"verify_error,omitempty"`
	SubjectCN         string   `json:"subject_cn,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	SANs              []string `json:"sans,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	DaysRemaining     *int     `json:"days_remaining,omitempty"`
	Serial            string   `json:"serial,omitempty"`
	FingerprintSHA256 string   `json:"fingerprint_sha256,omitempty"`
	Version           string   `json:"version,omitempty"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
}

type PortResult struct {
	Spec      string         `json:"spec"`
	Port      int            `json:"port"`
	Proto     string         `json:"proto"`
	Category  string         `json:"category"`
	Status    string         `json:"status"`
	Service   string         `json:"service,omitempty"`
	Banner    string         `json:"banner,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
	TLS       *TLSInfo       `json:"tls,omitempty"`
	LatencyMs int64          `json:"latency_ms"`
	Error     string         `json:"error,omitempty"`
}

type ScanResponse struct {
	TargetIP   string       `json:"target_ip"`
	ScannedAt  string       `json:"scanned_at"`
	DurationMs int64        `json:"duration_ms"`
	Results    []PortResult `json:"results"`
}

type ScanOptions struct {
	allowLoopback bool
}

var (
	htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*([^<]{1,200}?)\s*</title>`)
)

// ValidateRequest normalizes and validates a ScanRequest.
func ValidateRequest(req ScanRequest) (ScanRequest, error) {
	return validateRequestWithOptions(req, ScanOptions{})
}

func validateRequestWithOptions(req ScanRequest, opts ScanOptions) (ScanRequest, error) {
	ipStr := strings.TrimSpace(req.TargetIP)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ScanRequest{}, fmt.Errorf("invalid target_ip: %q", req.TargetIP)
	}
	if !opts.allowLoopback && ip.IsLoopback() {
		return ScanRequest{}, fmt.Errorf("target_ip loopback address is not allowed: %s", ip.String())
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ScanRequest{}, fmt.Errorf("target_ip link-local address is not allowed: %s", ip.String())
	}
	if ip.IsMulticast() || ip.IsUnspecified() {
		return ScanRequest{}, fmt.Errorf("target_ip multicast/unspecified address is not allowed: %s", ip.String())
	}

	if len(req.Ports) == 0 {
		return ScanRequest{}, fmt.Errorf("at least one port spec is required")
	}
	if len(req.Ports) > MaxScanPorts {
		return ScanRequest{}, fmt.Errorf("too many port specs (max %d)", MaxScanPorts)
	}

	seen := make(map[string]struct{}, len(req.Ports))
	normPorts := make([]PortSpec, 0, len(req.Ports))
	for _, p := range req.Ports {
		if p.Port < 1 || p.Port > 65535 {
			return ScanRequest{}, fmt.Errorf("invalid port number: %d", p.Port)
		}
		proto := strings.ToLower(strings.TrimSpace(p.Proto))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "udp" {
			return ScanRequest{}, fmt.Errorf("invalid protocol %q for port %d", p.Proto, p.Port)
		}
		key := fmt.Sprintf("%d/%s", p.Port, proto)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		hint := strings.ToLower(strings.TrimSpace(p.Hint))
		normPorts = append(normPorts, PortSpec{
			Port:  p.Port,
			Proto: proto,
			Hint:  hint,
		})
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = DefaultTimeoutSec
	} else if timeoutSec > MaxTimeoutSec {
		timeoutSec = MaxTimeoutSec
	}

	return ScanRequest{
		TargetIP:   ip.String(),
		Ports:      normPorts,
		TimeoutSec: timeoutSec,
	}, nil
}

// Scan probes the requested ports on target_ip and returns banners and TLS metadata.
func Scan(ctx context.Context, req ScanRequest) (ScanResponse, error) {
	return ScanWithOptions(ctx, req, ScanOptions{})
}

func ScanWithOptions(ctx context.Context, req ScanRequest, opts ScanOptions) (ScanResponse, error) {
	norm, err := validateRequestWithOptions(req, opts)
	if err != nil {
		return ScanResponse{}, err
	}

	start := time.Now()
	overallTimeout := time.Duration(norm.TimeoutSec*4) * time.Second
	if overallTimeout < 15*time.Second {
		overallTimeout = 15 * time.Second
	}
	if overallTimeout > 45*time.Second {
		overallTimeout = 45 * time.Second
	}
	scanCtx, cancel := context.WithTimeout(ctx, overallTimeout)
	defer cancel()

	results := make([]PortResult, len(norm.Ports))
	sem := make(chan struct{}, scanConcurrency)
	var wg sync.WaitGroup
	perPortTimeout := time.Duration(norm.TimeoutSec) * time.Second

	for idx, spec := range norm.Ports {
		wg.Add(1)
		go func(i int, ps PortSpec) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-scanCtx.Done():
				results[i] = PortResult{
					Spec:     fmt.Sprintf("%d/%s", ps.Port, ps.Proto),
					Port:     ps.Port,
					Proto:    ps.Proto,
					Category: inferCategory(ps),
					Status:   "timeout",
					Error:    scanCtx.Err().Error(),
				}
				return
			}
			results[i] = probePort(scanCtx, norm.TargetIP, ps, perPortTimeout)
		}(idx, spec)
	}
	wg.Wait()

	return ScanResponse{
		TargetIP:   norm.TargetIP,
		ScannedAt:  time.Now().UTC().Format(time.RFC3339),
		DurationMs: time.Since(start).Milliseconds(),
		Results:    results,
	}, nil
}

func inferCategory(ps PortSpec) string {
	switch ps.Hint {
	case "web", "mail", "dns", "smb", "redis", "rdbms":
		return ps.Hint
	}
	switch ps.Port {
	case 80, 443, 8000, 8080, 8443, 8888:
		return "web"
	case 25, 110, 143, 465, 587, 993, 995:
		return "mail"
	case 53:
		return "dns"
	case 139, 445:
		return "smb"
	case 6379:
		return "redis"
	case 1433, 1521, 3306, 5432:
		return "rdbms"
	default:
		return "other"
	}
}

func probePort(ctx context.Context, targetIP string, ps PortSpec, timeout time.Duration) PortResult {
	cat := inferCategory(ps)
	res := PortResult{
		Spec:     fmt.Sprintf("%d/%s", ps.Port, ps.Proto),
		Port:     ps.Port,
		Proto:    ps.Proto,
		Category: cat,
		Status:   "error",
	}
	start := time.Now()
	defer func() {
		res.LatencyMs = time.Since(start).Milliseconds()
	}()

	addr := net.JoinHostPort(targetIP, strconv.Itoa(ps.Port))

	if ps.Proto == "udp" {
		if cat == "dns" || ps.Port == 53 {
			probeDNS(ctx, addr, "udp", timeout, &res)
		} else {
			probeGenericUDP(ctx, addr, timeout, &res)
		}
		return res
	}

	switch cat {
	case "web":
		probeWeb(ctx, targetIP, addr, ps.Port, timeout, &res)
	case "mail":
		probeMail(ctx, targetIP, addr, ps.Port, timeout, &res)
	case "dns":
		probeDNS(ctx, addr, "tcp", timeout, &res)
	case "smb":
		probeSMB(ctx, addr, timeout, &res)
	case "redis":
		probeRedis(ctx, addr, timeout, &res)
	case "rdbms":
		probeRDBMS(ctx, targetIP, addr, ps.Port, timeout, &res)
	default:
		probeGenericTCP(ctx, addr, timeout, &res)
	}
	return res
}

func dialTCP(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

func classifyDialError(err error) (status string, msg string) {
	if err == nil {
		return "open", ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", err.Error()
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout", err.Error()
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "connection refused") || strings.Contains(lower, "reset by peer") {
		return "closed", err.Error()
	}
	return "error", err.Error()
}

func sanitizeBanner(raw []byte) string {
	if len(raw) > MaxBannerReadBytes {
		raw = raw[:MaxBannerReadBytes]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range string(raw) {
		switch {
		case r == '\r':
			continue
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r >= 32 && r != 127:
			b.WriteRune(r)
		default:
			b.WriteByte('.')
		}
	}
	return strings.TrimSpace(b.String())
}

func extractTLSInfo(state tls.ConnectionState, targetIP string) *TLSInfo {
	info := &TLSInfo{
		Present:     true,
		Version:     tlsVersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
	}
	if len(state.PeerCertificates) == 0 {
		info.VerifyError = "no peer certificates presented"
		return info
	}
	leaf := state.PeerCertificates[0]
	info.SubjectCN = leaf.Subject.CommonName
	info.Issuer = leaf.Issuer.CommonName
	if info.Issuer == "" {
		info.Issuer = leaf.Issuer.String()
	}
	var sans []string
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	info.SANs = sans
	info.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	info.DaysRemaining = &days
	info.Serial = strings.ToUpper(leaf.SerialNumber.Text(16))
	sum := sha256.Sum256(leaf.Raw)
	info.FingerprintSHA256 = hex.EncodeToString(sum[:])

	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		Intermediates: intermediates,
		DNSName:       targetIP,
	}
	if _, err := leaf.Verify(opts); err != nil {
		info.Verified = false
		info.VerifyError = err.Error()
	} else {
		info.Verified = true
	}
	return info
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func dialTLS(ctx context.Context, addr string, timeout time.Duration) (*tls.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tconn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // Scanner intentionally inspects self-signed/expired certs.
		MinVersion:         tls.VersionTLS10,
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tconn, nil
}

func probeWeb(ctx context.Context, targetIP, addr string, port int, timeout time.Duration, res *PortResult) {
	tryTLS := port == 443 || port == 8443 || port == 9443
	if !tryTLS && port != 80 && port != 8080 && port != 8000 && port != 8888 {
		tryTLS = true
	}

	var conn net.Conn
	var err error
	usedTLS := false

	if tryTLS {
		tconn, terr := dialTLS(ctx, addr, timeout)
		if terr == nil {
			usedTLS = true
			res.TLS = extractTLSInfo(tconn.ConnectionState(), targetIP)
			conn = tconn
		} else if port == 443 || port == 8443 || port == 9443 {
			// Check plain TCP in case TLS failed on an open port or closed port.
			pconn, perr := dialTCP(ctx, addr, timeout)
			if perr != nil {
				res.Status, res.Error = classifyDialError(perr)
				return
			}
			res.Status = "open"
			res.Service = "http/tls-failed"
			res.Error = fmt.Sprintf("TLS handshake failed: %v", terr)
			conn = pconn
		} else {
			conn, err = dialTCP(ctx, addr, timeout)
			if err != nil {
				res.Status, res.Error = classifyDialError(err)
				return
			}
		}
	} else {
		conn, err = dialTCP(ctx, addr, timeout)
		if err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
	}
	defer conn.Close()

	res.Status = "open"
	if usedTLS {
		res.Service = "https"
	} else if res.Service == "" {
		res.Service = "http"
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	reqStr := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: HostOps-ASM-Probe/1.0\r\nConnection: close\r\n\r\n", targetIP)
	_, _ = io.WriteString(conn, reqStr)
	raw, _ := io.ReadAll(io.LimitReader(conn, MaxBannerReadBytes))
	rawText := sanitizeBanner(raw)

	statusLine, headers, body := parseHTTPResponse(rawText)
	if statusLine == "" || strings.Contains(statusLine, " 405 ") || strings.Contains(statusLine, " 501 ") {
		// Retry with GET / in a fresh connection to capture Server/title when HEAD is rejected.
		if getRaw := fetchHTTPGet(ctx, targetIP, addr, usedTLS, timeout); getRaw != "" {
			rawText = getRaw
			statusLine, headers, body = parseHTTPResponse(rawText)
		}
	}

	details := map[string]any{}
	if statusLine != "" {
		details["http_status"] = statusLine
	}
	for _, k := range []string{"server", "x-powered-by", "location", "content-type"} {
		if v, ok := headers[k]; ok && v != "" {
			details[strings.ReplaceAll(k, "-", "_")] = v
		}
	}
	if m := htmlTitleRe.FindStringSubmatch(body); len(m) == 2 {
		title := strings.Join(strings.Fields(m[1]), " ")
		if title != "" {
			details["title"] = title
		}
	}
	if len(details) > 0 {
		res.Details = details
	}

	var bannerLines []string
	if statusLine != "" {
		bannerLines = append(bannerLines, statusLine)
	}
	if s := headers["server"]; s != "" {
		bannerLines = append(bannerLines, "Server: "+s)
	}
	if xp := headers["x-powered-by"]; xp != "" {
		bannerLines = append(bannerLines, "X-Powered-By: "+xp)
	}
	if loc := headers["location"]; loc != "" {
		bannerLines = append(bannerLines, "Location: "+loc)
	}
	if t, ok := details["title"].(string); ok && t != "" {
		bannerLines = append(bannerLines, "Title: "+t)
	}
	if len(bannerLines) > 0 {
		res.Banner = strings.Join(bannerLines, "\n")
	} else {
		res.Banner = rawText
	}
}

func fetchHTTPGet(ctx context.Context, targetIP, addr string, useTLS bool, timeout time.Duration) string {
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = dialTLS(ctx, addr, timeout)
	} else {
		conn, err = dialTCP(ctx, addr, timeout)
	}
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	reqStr := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: HostOps-ASM-Probe/1.0\r\nConnection: close\r\n\r\n", targetIP)
	_, _ = io.WriteString(conn, reqStr)
	raw, _ := io.ReadAll(io.LimitReader(conn, MaxBannerReadBytes))
	return sanitizeBanner(raw)
}

func parseHTTPResponse(raw string) (string, map[string]string, string) {
	headers := map[string]string{}
	if raw == "" {
		return "", headers, ""
	}
	parts := strings.SplitN(raw, "\n\n", 2)
	head := parts[0]
	body := ""
	if len(parts) == 2 {
		body = parts[1]
	}
	lines := strings.Split(head, "\n")
	statusLine := strings.TrimSpace(lines[0])
	for _, ln := range lines[1:] {
		idx := strings.IndexByte(ln, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(ln[:idx]))
		v := strings.TrimSpace(ln[idx+1:])
		if _, exists := headers[k]; !exists {
			headers[k] = v
		}
	}
	return statusLine, headers, body
}

func readLineBounded(r *bufio.Reader, maxBytes int) string {
	var out []byte
	for len(out) < maxBytes {
		b, err := r.ReadByte()
		if err != nil {
			break
		}
		out = append(out, b)
		if b == '\n' {
			break
		}
	}
	return sanitizeBanner(out)
}

func readSMTPMultiLine(r *bufio.Reader, maxBytes int) []string {
	var lines []string
	total := 0
	for total < maxBytes {
		ln := readLineBounded(r, maxBytes-total)
		if ln == "" {
			break
		}
		lines = append(lines, ln)
		total += len(ln)
		if len(ln) >= 4 && ln[3] == ' ' {
			break
		}
		if len(ln) < 4 {
			break
		}
	}
	return lines
}

func probeMail(ctx context.Context, targetIP, addr string, port int, timeout time.Duration, res *PortResult) {
	implicitTLS := port == 465 || port == 993 || port == 995
	var conn net.Conn
	var err error
	if implicitTLS {
		tconn, terr := dialTLS(ctx, addr, timeout)
		if terr != nil {
			res.Status, res.Error = classifyDialError(terr)
			return
		}
		res.TLS = extractTLSInfo(tconn.ConnectionState(), targetIP)
		conn = tconn
	} else {
		conn, err = dialTCP(ctx, addr, timeout)
		if err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
	}
	defer conn.Close()
	res.Status = "open"
	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)
	var bannerParts []string

	switch port {
	case 143, 993:
		res.Service = "imap"
		if implicitTLS {
			res.Service = "imaps"
		}
		if g := readLineBounded(reader, 1024); g != "" {
			bannerParts = append(bannerParts, g)
		}
		_, _ = io.WriteString(conn, "a1 CAPABILITY\r\n")
		for i := 0; i < 4; i++ {
			ln := readLineBounded(reader, 1024)
			if ln == "" {
				break
			}
			bannerParts = append(bannerParts, ln)
			if strings.HasPrefix(ln, "a1 ") {
				break
			}
		}
		_, _ = io.WriteString(conn, "a2 LOGOUT\r\n")
	case 110, 995:
		res.Service = "pop3"
		if implicitTLS {
			res.Service = "pop3s"
		}
		if g := readLineBounded(reader, 1024); g != "" {
			bannerParts = append(bannerParts, g)
		}
		_, _ = io.WriteString(conn, "CAPA\r\n")
		for i := 0; i < 12; i++ {
			ln := readLineBounded(reader, 512)
			if ln == "" || ln == "." {
				break
			}
			bannerParts = append(bannerParts, ln)
			if strings.HasPrefix(ln, "-ERR") {
				break
			}
		}
		_, _ = io.WriteString(conn, "QUIT\r\n")
	default:
		// SMTP (25, 465, 587)
		res.Service = "smtp"
		if implicitTLS {
			res.Service = "smtps"
		}
		greeting := readSMTPMultiLine(reader, 1024)
		bannerParts = append(bannerParts, greeting...)
		_, _ = io.WriteString(conn, "EHLO hostops.probe\r\n")
		ehlo := readSMTPMultiLine(reader, 2048)
		bannerParts = append(bannerParts, ehlo...)
		hasStartTLS := false
		for _, ln := range ehlo {
			if strings.Contains(strings.ToUpper(ln), "STARTTLS") {
				hasStartTLS = true
				break
			}
		}
		if !implicitTLS && hasStartTLS {
			_, _ = io.WriteString(conn, "STARTTLS\r\n")
			stResp := readLineBounded(reader, 512)
			if strings.HasPrefix(stResp, "220") {
				tconn := tls.Client(conn, &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec
					MinVersion:         tls.VersionTLS10,
				})
				if terr := tconn.HandshakeContext(ctx); terr == nil {
					res.TLS = extractTLSInfo(tconn.ConnectionState(), targetIP)
					_, _ = io.WriteString(tconn, "QUIT\r\n")
				}
			}
		} else {
			_, _ = io.WriteString(conn, "QUIT\r\n")
		}
	}
	res.Banner = strings.Join(bannerParts, "\n")
}

func buildVersionBindQuery(txID uint16) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, txID)
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0100)) // RD=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))      // QDCOUNT=1
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	// QNAME: version.bind.
	buf.WriteByte(7)
	buf.WriteString("version")
	buf.WriteByte(4)
	buf.WriteString("bind")
	buf.WriteByte(0)
	_ = binary.Write(&buf, binary.BigEndian, uint16(16)) // QTYPE TXT
	_ = binary.Write(&buf, binary.BigEndian, uint16(3))  // QCLASS CH
	return buf.Bytes()
}

func skipDNSName(msg []byte, offset int) (int, bool) {
	for offset < len(msg) {
		l := int(msg[offset])
		if l == 0 {
			return offset + 1, true
		}
		if l&0xC0 == 0xC0 {
			if offset+2 > len(msg) {
				return 0, false
			}
			return offset + 2, true
		}
		offset += 1 + l
		if offset > len(msg) {
			return 0, false
		}
	}
	return 0, false
}

func parseDNSResponse(resp []byte) (rcode int, ra bool, txts []string) {
	if len(resp) < 12 {
		return -1, false, nil
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	rcode = int(flags & 0x000F)
	ra = (flags & 0x0080) != 0
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(resp, off)
		if !ok || next+4 > len(resp) {
			return rcode, ra, nil
		}
		off = next + 4
	}
	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(resp, off)
		if !ok || next+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(resp) {
			break
		}
		if rtype == 16 && rdlen > 0 {
			p := rdataStart
			var parts []string
			for p < rdataEnd {
				slen := int(resp[p])
				p++
				if p+slen > rdataEnd {
					break
				}
				parts = append(parts, sanitizeBanner(resp[p:p+slen]))
				p += slen
			}
			if len(parts) > 0 {
				txts = append(txts, strings.Join(parts, ""))
			}
		}
		off = rdataEnd
	}
	return rcode, ra, txts
}

func dnsRcodeName(rc int) string {
	switch rc {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE(%d)", rc)
	}
}

func probeDNS(ctx context.Context, addr, proto string, timeout time.Duration, res *PortResult) {
	query := buildVersionBindQuery(0x4850)
	var resp []byte
	if proto == "udp" {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(query); err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
		resp = buf[:n]
	} else {
		conn, err := dialTCP(ctx, addr, timeout)
		if err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		frame := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
		copy(frame[2:], query)
		if _, err := conn.Write(frame); err != nil {
			res.Status, res.Error = classifyDialError(err)
			return
		}
		lenBuf := make([]byte, 2)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			res.Status = "open"
			res.Service = "dns"
			res.Error = fmt.Sprintf("TCP connected, DNS read failed: %v", err)
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf))
		if msgLen <= 0 || msgLen > 4096 {
			res.Status = "open"
			res.Service = "dns"
			res.Banner = fmt.Sprintf("invalid DNS TCP frame length %d", msgLen)
			return
		}
		resp = make([]byte, msgLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			res.Status = "open"
			res.Service = "dns"
			res.Error = err.Error()
			return
		}
	}

	res.Status = "open"
	res.Service = "dns"
	rcode, ra, txts := parseDNSResponse(resp)
	if rcode < 0 {
		res.Banner = fmt.Sprintf("DNS response (%d bytes, unparsed)", len(resp))
		return
	}
	details := map[string]any{
		"rcode":               dnsRcodeName(rcode),
		"recursion_available": ra,
	}
	if len(txts) > 0 {
		details["version_bind"] = txts[0]
		res.Banner = fmt.Sprintf("version.bind: %s (RCODE=%s, RA=%v)", txts[0], dnsRcodeName(rcode), ra)
	} else {
		res.Banner = fmt.Sprintf("DNS responded RCODE=%s, RecursionAvailable=%v", dnsRcodeName(rcode), ra)
	}
	res.Details = details
}

func buildSMB2Negotiate() []byte {
	// SMB2 Header (64 bytes) + Negotiate Request (36 bytes + 5 dialects * 2 = 46 bytes)
	smb := make([]byte, 64+46)
	copy(smb[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb[4:6], 64)    // StructureSize
	binary.LittleEndian.PutUint16(smb[12:14], 0)    // Command: NEGOTIATE (0)
	binary.LittleEndian.PutUint16(smb[14:16], 1)    // CreditRequest
	binary.LittleEndian.PutUint16(smb[64:66], 36)   // Negotiate StructureSize
	binary.LittleEndian.PutUint16(smb[66:68], 5)    // DialectCount
	binary.LittleEndian.PutUint16(smb[68:70], 1)    // SecurityMode: signing enabled
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	for i, d := range dialects {
		off := 100 + i*2
		binary.LittleEndian.PutUint16(smb[off:off+2], d)
	}
	// NetBIOS Session Service 4-byte framing
	frame := make([]byte, 4+len(smb))
	frame[0] = 0x00
	frame[1] = byte((len(smb) >> 16) & 0xff)
	frame[2] = byte((len(smb) >> 8) & 0xff)
	frame[3] = byte(len(smb) & 0xff)
	copy(frame[4:], smb)
	return frame
}

func smbDialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	case 0x0311:
		return "SMB 3.1.1"
	case 0x02ff:
		return "SMB 2.x wildcard"
	default:
		return fmt.Sprintf("0x%04x", d)
	}
}

func probeSMB(ctx context.Context, addr string, timeout time.Duration, res *PortResult) {
	conn, err := dialTCP(ctx, addr, timeout)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	res.Status = "open"
	res.Service = "smb"
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(buildSMB2Negotiate()); err != nil {
		res.Error = err.Error()
		return
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		res.Banner = fmt.Sprintf("SMB port open (no negotiate reply: %v)", err)
		return
	}
	msgLen := (int(hdr[1]) << 16) | (int(hdr[2]) << 8) | int(hdr[3])
	if msgLen < 4 || msgLen > 8192 {
		res.Banner = fmt.Sprintf("SMB port open (frame len=%d)", msgLen)
		return
	}
	payload := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		res.Banner = fmt.Sprintf("SMB port open (partial reply: %v)", err)
		return
	}

	if len(payload) >= 72 && bytes.Equal(payload[0:4], []byte{0xfe, 'S', 'M', 'B'}) {
		secMode := binary.LittleEndian.Uint16(payload[66:68])
		dialect := binary.LittleEndian.Uint16(payload[68:70])
		signingEnabled := (secMode & 0x01) != 0
		signingRequired := (secMode & 0x02) != 0
		dialectStr := smbDialectName(dialect)
		res.Details = map[string]any{
			"dialect":          dialectStr,
			"signing_enabled":  signingEnabled,
			"signing_required": signingRequired,
		}
		res.Banner = fmt.Sprintf("%s Negotiate OK (signing_enabled=%v, signing_required=%v)", dialectStr, signingEnabled, signingRequired)
		return
	}
	if len(payload) >= 4 && bytes.Equal(payload[0:4], []byte{0xff, 'S', 'M', 'B'}) {
		res.Details = map[string]any{"dialect": "SMB1"}
		res.Banner = "SMB1 Negotiate Response detected"
		return
	}
	res.Banner = sanitizeBanner(payload)
}

func probeRedis(ctx context.Context, addr string, timeout time.Duration, res *PortResult) {
	conn, err := dialTCP(ctx, addr, timeout)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	res.Status = "open"
	res.Service = "redis"
	_ = conn.SetDeadline(time.Now().Add(timeout))

	_, _ = io.WriteString(conn, "PING\r\n")
	reader := bufio.NewReader(conn)
	pingResp := readLineBounded(reader, 512)
	if pingResp == "" {
		res.Banner = "Redis port open (empty response to PING)"
		return
	}
	details := map[string]any{"ping_response": pingResp}
	lines := []string{"PING -> " + pingResp}
	if strings.HasPrefix(pingResp, "+PONG") {
		details["unauthenticated"] = true
		_, _ = io.WriteString(conn, "INFO server\r\n")
		buf := make([]byte, 2048)
		n, _ := reader.Read(buf)
		infoText := sanitizeBanner(buf[:n])
		for _, ln := range strings.Split(infoText, "\n") {
			if strings.HasPrefix(ln, "redis_version:") || strings.HasPrefix(ln, "os:") || strings.HasPrefix(ln, "redis_mode:") {
				lines = append(lines, ln)
				parts := strings.SplitN(ln, ":", 2)
				if len(parts) == 2 {
					details[parts[0]] = strings.TrimSpace(parts[1])
				}
			}
		}
	} else if strings.Contains(strings.ToUpper(pingResp), "NOAUTH") || strings.Contains(strings.ToUpper(pingResp), "AUTH") {
		details["unauthenticated"] = false
	}
	res.Details = details
	res.Banner = strings.Join(lines, "\n")
}

func probeRDBMS(ctx context.Context, targetIP, addr string, port int, timeout time.Duration, res *PortResult) {
	switch port {
	case 3306:
		probeMySQL(ctx, addr, timeout, res)
	case 5432:
		probePostgres(ctx, targetIP, addr, timeout, res)
	case 1433:
		probeMSSQL(ctx, addr, timeout, res)
	default:
		res.Service = "rdbms"
		probeGenericTCP(ctx, addr, timeout, res)
	}
}

func probeMySQL(ctx context.Context, addr string, timeout time.Duration, res *PortResult) {
	conn, err := dialTCP(ctx, addr, timeout)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	res.Status = "open"
	res.Service = "mysql"
	_ = conn.SetDeadline(time.Now().Add(timeout))

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		res.Banner = fmt.Sprintf("MySQL port open (no handshake: %v)", err)
		return
	}
	pktLen := int(hdr[0]) | (int(hdr[1]) << 8) | (int(hdr[2]) << 16)
	if pktLen <= 0 || pktLen > 4096 {
		res.Banner = fmt.Sprintf("MySQL port open (packet len=%d)", pktLen)
		return
	}
	pkt := make([]byte, pktLen)
	if _, err := io.ReadFull(conn, pkt); err != nil {
		res.Banner = fmt.Sprintf("MySQL port open (truncated handshake: %v)", err)
		return
	}
	protoVer := pkt[0]
	if protoVer == 0xff && len(pkt) >= 3 {
		errCode := binary.LittleEndian.Uint16(pkt[1:3])
		errMsg := sanitizeBanner(pkt[3:])
		res.Banner = fmt.Sprintf("MySQL ERR(%d): %s", errCode, errMsg)
		res.Details = map[string]any{"error_code": errCode}
		return
	}
	nulIdx := bytes.IndexByte(pkt[1:], 0)
	verStr := ""
	if nulIdx >= 0 {
		verStr = sanitizeBanner(pkt[1 : 1+nulIdx])
	} else {
		verStr = sanitizeBanner(pkt[1:])
	}
	res.Details = map[string]any{
		"protocol_version": int(protoVer),
		"server_version":   verStr,
	}
	res.Banner = fmt.Sprintf("MySQL protocol v%d / version: %s", protoVer, verStr)
}

func probePostgres(ctx context.Context, targetIP, addr string, timeout time.Duration, res *PortResult) {
	conn, err := dialTCP(ctx, addr, timeout)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	res.Status = "open"
	res.Service = "postgresql"
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
	sslReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslReq); err != nil {
		res.Error = err.Error()
		return
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(conn, one); err != nil {
		res.Banner = fmt.Sprintf("PostgreSQL port open (no SSLRequest reply: %v)", err)
		return
	}
	sslSupported := one[0] == 'S'
	details := map[string]any{"ssl_supported": sslSupported}

	var activeConn net.Conn = conn
	if sslSupported {
		tconn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
		})
		if terr := tconn.HandshakeContext(ctx); terr == nil {
			res.TLS = extractTLSInfo(tconn.ConnectionState(), targetIP)
			activeConn = tconn
		}
	}

	// Send minimal StartupMessage (protocol 3.0 = 0x00030000, user=hostops_probe)
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint32(196608))
	body.WriteString("user\x00hostops_probe\x00database\x00postgres\x00\x00")
	pkt := make([]byte, 4+body.Len())
	binary.BigEndian.PutUint32(pkt[:4], uint32(len(pkt)))
	copy(pkt[4:], body.Bytes())
	_, _ = activeConn.Write(pkt)

	buf := make([]byte, 1024)
	n, _ := activeConn.Read(buf)
	respBanner := ""
	if n > 0 {
		respBanner = parsePGMessageSummary(buf[:n])
	}
	if respBanner != "" {
		res.Banner = fmt.Sprintf("PostgreSQL SSL=%v | %s", sslSupported, respBanner)
	} else {
		res.Banner = fmt.Sprintf("PostgreSQL SSLRequest=%c (ssl_supported=%v)", one[0], sslSupported)
	}
	res.Details = details
}

func parsePGMessageSummary(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	switch raw[0] {
	case 'R':
		if len(raw) >= 9 {
			authType := binary.BigEndian.Uint32(raw[5:9])
			return fmt.Sprintf("AuthRequest(type=%d)", authType)
		}
		return "AuthRequest"
	case 'E':
		return "ErrorResponse: " + sanitizeBanner(raw[5:])
	default:
		return sanitizeBanner(raw)
	}
}

func probeMSSQL(ctx context.Context, addr string, timeout time.Duration, res *PortResult) {
	conn, err := dialTCP(ctx, addr, timeout)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	res.Status = "open"
	res.Service = "mssql"
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Minimal TDS 7.x Pre-Login packet (Header 8 bytes + VERSION option 0x00 + TERMINATOR 0xff + 6-byte version payload)
	prelogin := []byte{
		0x12, 0x01, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x00, // TDS header (len=26)
		0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION token at offset 11, len 6
		0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION token at offset 17, len 1
		0xff,                         // TERMINATOR
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // VERSION data
		0x02, // ENCRYPT_NOT_SUP
	}
	if _, err := conn.Write(prelogin); err != nil {
		res.Error = err.Error()
		return
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 8 {
		res.Banner = "MSSQL port open (no TDS prelogin response)"
		return
	}
	if buf[0] == 0x04 {
		// Parse VERSION token if present in TDS payload (starts at byte 8)
		payload := buf[8:n]
		for off := 0; off+5 <= len(payload); off += 5 {
			tok := payload[off]
			if tok == 0xff {
				break
			}
			if tok == 0x00 {
				vOff := int(binary.BigEndian.Uint16(payload[off+1 : off+3]))
				vLen := int(binary.BigEndian.Uint16(payload[off+3 : off+5]))
				if vLen >= 4 && vOff+4 <= len(payload) {
					maj := payload[vOff]
					min := payload[vOff+1]
					bld := binary.BigEndian.Uint16(payload[vOff+2 : vOff+4])
					ver := fmt.Sprintf("%d.%d.%d", maj, min, bld)
					res.Details = map[string]any{"tds_version": ver}
					res.Banner = fmt.Sprintf("MSSQL TDS Pre-Login version: %s", ver)
					return
				}
			}
		}
		res.Banner = "MSSQL TDS Pre-Login response received"
		return
	}
	res.Banner = sanitizeBanner(buf[:n])
}

func probeGenericTCP(ctx context.Context, addr string, timeout time.Duration, res *PortResult) {
	conn, err := dialTCP(ctx, addr, timeout)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	res.Status = "open"
	if res.Service == "" {
		res.Service = "tcp"
	}
	readTimeout := timeout
	if readTimeout > 2*time.Second {
		readTimeout = 2 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	buf := make([]byte, MaxBannerReadBytes)
	n, _ := conn.Read(buf)
	if n > 0 {
		res.Banner = sanitizeBanner(buf[:n])
	}
}

func probeGenericUDP(ctx context.Context, addr string, timeout time.Duration, res *PortResult) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		res.Status, res.Error = classifyDialError(err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, _ = conn.Write([]byte("\r\n"))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		status, msg := classifyDialError(err)
		if status == "timeout" {
			res.Status = "open|filtered"
			res.Service = "udp"
			res.Banner = "UDP timeout (no ICMP unreachable or payload reply)"
		} else {
			res.Status = status
			res.Error = msg
		}
		return
	}
	res.Status = "open"
	res.Service = "udp"
	res.Banner = sanitizeBanner(buf[:n])
}
