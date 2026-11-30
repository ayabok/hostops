package console

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

var (
	validDockerContainerIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	validDockerExecUserRe    = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,64}$`)
)

// DockerExecRequest describes a validated interactive exec session inside a Docker container.
type DockerExecRequest struct {
	ContainerID string
	Shell       string
	User        string
	Cols        uint16
	Rows        uint16
}

func clampConsoleDims(cols, rows uint16) (uint16, uint16) {
	if cols == 0 {
		cols = 120
	} else if cols < 20 {
		cols = 20
	} else if cols > 500 {
		cols = 500
	}
	if rows == 0 {
		rows = 36
	} else if rows < 5 {
		rows = 5
	} else if rows > 200 {
		rows = 200
	}
	return cols, rows
}

// ValidateDockerExecRequest normalizes and validates Docker container console parameters.
func ValidateDockerExecRequest(req DockerExecRequest) (DockerExecRequest, error) {
	req.ContainerID = strings.TrimSpace(req.ContainerID)
	if !validDockerContainerIDRe.MatchString(req.ContainerID) {
		return req, fmt.Errorf("invalid container_id %q", req.ContainerID)
	}

	req.Shell = strings.TrimSpace(req.Shell)
	if req.Shell == "" {
		req.Shell = "auto"
	}
	switch req.Shell {
	case "auto", "/bin/bash", "/bin/sh", "/bin/ash", "/bin/zsh":
	default:
		return req, fmt.Errorf("unsupported shell %q", req.Shell)
	}

	req.User = strings.TrimSpace(req.User)
	if req.User != "" && !validDockerExecUserRe.MatchString(req.User) {
		return req, fmt.Errorf("invalid container user %q", req.User)
	}

	req.Cols, req.Rows = clampConsoleDims(req.Cols, req.Rows)
	return req, nil
}

func buildDockerExecCmd(shell string) []string {
	if shell == "" || shell == "auto" {
		return []string{"/bin/sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi"}
	}
	return []string{shell}
}

func (h *Handler) AcquireDockerSession(req DockerExecRequest) (DockerExecRequest, func(), int, error) {
	validated, err := ValidateDockerExecRequest(req)
	if err != nil {
		return DockerExecRequest{}, nil, http.StatusBadRequest, err
	}
	release, status, err := h.acquireSessionSlot()
	if err != nil {
		return DockerExecRequest{}, nil, status, err
	}
	return validated, release, 0, nil
}

// ValidateMoshDockerAccess validates a Docker console request and checks console enablement.
func (h *Handler) ValidateMoshDockerAccess(req DockerExecRequest) (DockerExecRequest, int, error) {
	cfg := h.configSnapshot()
	if !cfg.Enabled {
		return DockerExecRequest{}, http.StatusForbidden, fmt.Errorf("remote console disabled")
	}
	validated, err := ValidateDockerExecRequest(req)
	if err != nil {
		return DockerExecRequest{}, http.StatusBadRequest, err
	}
	return validated, 0, nil
}

func (h *Handler) ServeDockerWS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := DockerExecRequest{
		ContainerID: q.Get("container_id"),
		Shell:       q.Get("shell"),
		User:        q.Get("user"),
		Cols:        parseU16(q.Get("cols"), 120),
		Rows:        parseU16(q.Get("rows"), 36),
	}

	if strings.EqualFold(strings.TrimSpace(q.Get("protocol")), "mosh") {
		validated, status, err := h.ValidateMoshDockerAccess(req)
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn.SetReadLimit(maxWSMessageBytes)
		h.RunMoshDockerSession(conn, validated, q.Get("session_id"), parseU64(q.Get("last_seq"), 0))
		return
	}

	validated, release, status, err := h.AcquireDockerSession(req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	defer release()

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxWSMessageBytes)
	h.RunDockerSession(conn, validated)
}

// RunMoshDockerSession creates or reattaches to a persistent Docker exec PTY session.
func (h *Handler) RunMoshDockerSession(conn WSConn, req DockerExecRequest, sessionID string, lastSeq uint64) {
	validated, _, err := h.ValidateMoshDockerAccess(req)
	if err != nil {
		sendMoshErrorAndClose(conn, "invalid_request", err.Error())
		return
	}
	sess, reattached, errCode, err := h.sessions.createOrGet(sessionCreateSpec{
		SessionID: sessionID,
		Kind:      "docker",
		Target:    validated.ContainerID,
		User:      validated.User,
		Cols:      validated.Cols,
		Rows:      validated.Rows,
		StartBackend: func(cols, rows uint16) (sessionBackend, error) {
			socketPath := h.resolveDockerSocketPath()
			if fi, statErr := os.Stat(socketPath); statErr != nil || fi.Mode()&os.ModeSocket == 0 {
				return nil, fmt.Errorf("docker socket unavailable (%s)", socketPath)
			}
			execReq := validated
			execReq.Cols = cols
			execReq.Rows = rows
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			execID, createErr := createDockerExec(ctx, socketPath, execReq)
			cancel()
			if createErr != nil {
				return nil, createErr
			}
			netConn, br, startErr := startDockerExecHijack(socketPath, execID, cols, rows)
			if startErr != nil {
				return nil, startErr
			}
			rCtx, rCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = resizeDockerExec(rCtx, socketPath, execID, cols, rows)
			rCancel()
			return newDockerExecBackend(netConn, br, socketPath, execID), nil
		},
	})
	if err != nil {
		sendMoshErrorAndClose(conn, errCode, err.Error())
		return
	}
	h.sessions.attach(sess, conn, lastSeq, validated.Cols, validated.Rows, reattached)
}

func (h *Handler) RunDockerSession(conn WSConn, req DockerExecRequest) {
	defer conn.Close()

	var writeMu sync.Mutex
	writeWS := func(msgType int, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(msgType, data)
	}

	validated, err := ValidateDockerExecRequest(req)
	if err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[docker exec validation error: %v]\r\n", err)))
		return
	}

	socketPath := h.resolveDockerSocketPath()
	if fi, err := os.Stat(socketPath); err != nil || fi.Mode()&os.ModeSocket == 0 {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[docker socket unavailable (%s)]\r\n", socketPath)))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	execID, err := createDockerExec(ctx, socketPath, validated)
	cancel()
	if err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[docker exec create error: %v]\r\n", err)))
		return
	}

	netConn, br, err := startDockerExecHijack(socketPath, execID, validated.Cols, validated.Rows)
	if err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[docker exec start error: %v]\r\n", err)))
		return
	}
	defer netConn.Close()

	resizeCtx, resizeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = resizeDockerExec(resizeCtx, socketPath, execID, validated.Cols, validated.Rows)
	resizeCancel()

	idleDur := time.Duration(h.configSnapshot().IdleTimeoutMinutes) * time.Minute
	idleTimer := time.NewTimer(idleDur)
	defer idleTimer.Stop()

	doneCh := make(chan struct{})

	// Docker PTY -> WebSocket (must read from bufio.Reader so buffered post-101 bytes are preserved)
	go func() {
		defer close(doneCh)
		defer conn.Close()
		buf := make([]byte, 16*1024)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				if werr := writeWS(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				if rerr != io.EOF {
					_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[docker exec closed: %v]\r\n", rerr)))
				}
				return
			}
		}
	}()

	// Idle watchdog
	go func() {
		select {
		case <-idleTimer.C:
			_ = writeWS(websocket.TextMessage, []byte("\r\n[session closed: idle timeout]\r\n"))
			_ = conn.Close()
			_ = netConn.Close()
		case <-doneCh:
		}
	}()

	// WebSocket -> Docker PTY
	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		idleTimer.Reset(idleDur)
		if msgType == websocket.BinaryMessage {
			if _, werr := netConn.Write(raw); werr != nil {
				return
			}
			continue
		}
		var msg wsClientMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			if _, werr := netConn.Write(raw); werr != nil {
				return
			}
			continue
		}
		switch msg.Type {
		case "input":
			if _, werr := netConn.Write([]byte(msg.Data)); werr != nil {
				return
			}
		case "resize":
			if msg.Cols > 0 && msg.Rows > 0 {
				c, r := clampConsoleDims(msg.Cols, msg.Rows)
				rCtx, rCancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = resizeDockerExec(rCtx, socketPath, execID, c, r)
				rCancel()
			}
		}
	}
}

func newDockerUnixClient(socketPath string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

func createDockerExec(ctx context.Context, socketPath string, req DockerExecRequest) (string, error) {
	payload := map[string]any{
		"AttachStdin":  true,
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          true,
		"Env":          []string{"TERM=xterm-256color"},
		"Cmd":          buildDockerExecCmd(req.Shell),
		"ConsoleSize":  []uint16{req.Rows, req.Cols},
	}
	if req.User != "" {
		payload["User"] = req.User
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	path := "/containers/" + url.PathEscape(req.ContainerID) + "/exec"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	client := newDockerUnixClient(socketPath, 8*time.Second)
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("docker API %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("decode docker exec response: %w", err)
	}
	if strings.TrimSpace(parsed.ID) == "" {
		return "", fmt.Errorf("docker API returned empty exec ID")
	}
	return parsed.ID, nil
}

func startDockerExecHijack(socketPath, execID string, cols, rows uint16) (net.Conn, *bufio.Reader, error) {
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return nil, nil, err
	}

	payload, err := json.Marshal(map[string]any{
		"Detach":      false,
		"Tty":         true,
		"ConsoleSize": []uint16{rows, cols},
	})
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	path := "/exec/" + url.PathEscape(execID) + "/start"
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "POST %s HTTP/1.1\r\n", path)
	reqBuf.WriteString("Host: docker\r\n")
	reqBuf.WriteString("Content-Type: application/json\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Upgrade: tcp\r\n")
	fmt.Fprintf(&reqBuf, "Content-Length: %d\r\n\r\n", len(payload))
	reqBuf.Write(payload)

	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("write exec start request: %w", err)
	}

	br := bufio.NewReader(conn)
	dummyReq, _ := http.NewRequest(http.MethodPost, "http://docker"+path, nil)
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("read exec start response: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("docker exec start returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	return conn, br, nil
}

func resizeDockerExec(ctx context.Context, socketPath, execID string, cols, rows uint16) error {
	path := fmt.Sprintf("/exec/%s/resize?h=%d&w=%d", url.PathEscape(execID), rows, cols)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	client := newDockerUnixClient(socketPath, 3*time.Second)
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("docker exec resize returned HTTP %d", resp.StatusCode)
	}
	return nil
}
