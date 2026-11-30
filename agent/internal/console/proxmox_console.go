package console

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

// ProxmoxConsoleRequest describes a validated console session for a Proxmox LXC or KVM guest.
type ProxmoxConsoleRequest struct {
	GuestType   string
	VMID        int
	Mode        string // lxc: "pty"; qemu: "vnc" | "serial"
	Shell       string // lxc: "auto" | "/bin/bash" | "/bin/sh"
	SerialIface string // qemu serial: "serial0".."serial3"
	Cols        uint16
	Rows        uint16
}

var vncUpgrader = websocket.Upgrader{
	CheckOrigin:  checkSameOriginOrNoOrigin,
	Subprotocols: []string{"binary"},
}

// ValidateProxmoxConsoleRequest normalizes and validates Proxmox guest console parameters.
func ValidateProxmoxConsoleRequest(req ProxmoxConsoleRequest) (ProxmoxConsoleRequest, error) {
	req.GuestType = strings.ToLower(strings.TrimSpace(req.GuestType))
	if req.GuestType != "lxc" && req.GuestType != "qemu" {
		return req, fmt.Errorf("invalid proxmox guest type %q (must be qemu or lxc)", req.GuestType)
	}
	if req.VMID < 1 || req.VMID > 999999999 {
		return req, fmt.Errorf("invalid vmid %d", req.VMID)
	}

	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	req.Shell = strings.TrimSpace(req.Shell)
	req.SerialIface = strings.ToLower(strings.TrimSpace(req.SerialIface))

	if req.GuestType == "lxc" {
		if req.Mode == "" {
			req.Mode = "pty"
		}
		if req.Mode != "pty" {
			return req, fmt.Errorf("unsupported mode %q for lxc guest", req.Mode)
		}
		if req.Shell == "" {
			req.Shell = "auto"
		}
		switch req.Shell {
		case "auto", "/bin/bash", "/bin/sh":
		default:
			return req, fmt.Errorf("unsupported lxc shell %q", req.Shell)
		}
		req.SerialIface = ""
	} else {
		if req.Mode == "" {
			req.Mode = "vnc"
		}
		if req.Mode != "vnc" && req.Mode != "serial" {
			return req, fmt.Errorf("unsupported mode %q for qemu guest", req.Mode)
		}
		if req.Mode == "serial" {
			if req.SerialIface == "" {
				req.SerialIface = "serial0"
			}
			switch req.SerialIface {
			case "serial0", "serial1", "serial2", "serial3":
			default:
				return req, fmt.Errorf("unsupported serial interface %q", req.SerialIface)
			}
		} else {
			req.SerialIface = ""
		}
		req.Shell = ""
	}

	req.Cols, req.Rows = clampConsoleDims(req.Cols, req.Rows)
	return req, nil
}

func (h *Handler) AcquireProxmoxSession(req ProxmoxConsoleRequest) (ProxmoxConsoleRequest, func(), int, error) {
	validated, err := ValidateProxmoxConsoleRequest(req)
	if err != nil {
		return ProxmoxConsoleRequest{}, nil, http.StatusBadRequest, err
	}
	pctBin, qmBin := h.proxmoxBins()
	if validated.GuestType == "lxc" && pctBin == "" {
		return ProxmoxConsoleRequest{}, nil, http.StatusServiceUnavailable, fmt.Errorf("pct binary not found on host")
	}
	if validated.GuestType == "qemu" && qmBin == "" {
		return ProxmoxConsoleRequest{}, nil, http.StatusServiceUnavailable, fmt.Errorf("qm binary not found on host")
	}
	release, status, err := h.acquireSessionSlot()
	if err != nil {
		return ProxmoxConsoleRequest{}, nil, status, err
	}
	return validated, release, 0, nil
}

func (h *Handler) buildProxmoxCmd(req ProxmoxConsoleRequest) (*exec.Cmd, error) {
	validated, err := ValidateProxmoxConsoleRequest(req)
	if err != nil {
		return nil, err
	}
	pctBin, qmBin := h.proxmoxBins()
	vmidStr := strconv.Itoa(validated.VMID)

	var cmd *exec.Cmd
	switch {
	case validated.GuestType == "lxc":
		if pctBin == "" {
			return nil, fmt.Errorf("pct binary not found")
		}
		if validated.Shell == "" || validated.Shell == "auto" {
			cmd = exec.Command(pctBin, "enter", vmidStr)
		} else {
			cmd = exec.Command(pctBin, "exec", vmidStr, "--", validated.Shell)
		}
	case validated.GuestType == "qemu" && validated.Mode == "serial":
		if qmBin == "" {
			return nil, fmt.Errorf("qm binary not found")
		}
		cmd = exec.Command(qmBin, "terminal", vmidStr, "-escape", "0x00", "-iface", validated.SerialIface)
	case validated.GuestType == "qemu" && validated.Mode == "vnc":
		if qmBin == "" {
			return nil, fmt.Errorf("qm binary not found")
		}
		cmd = exec.Command(qmBin, "vncproxy", vmidStr)
	default:
		return nil, fmt.Errorf("unsupported proxmox console mode %s/%s", validated.GuestType, validated.Mode)
	}

	cmd.Env = []string{
		"TERM=xterm-256color",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	return cmd, nil
}

// ValidateMoshProxmoxAccess validates a Proxmox console request and checks binary availability.
func (h *Handler) ValidateMoshProxmoxAccess(req ProxmoxConsoleRequest) (ProxmoxConsoleRequest, int, error) {
	cfg := h.configSnapshot()
	if !cfg.Enabled {
		return ProxmoxConsoleRequest{}, http.StatusForbidden, fmt.Errorf("remote console disabled")
	}
	validated, err := ValidateProxmoxConsoleRequest(req)
	if err != nil {
		return ProxmoxConsoleRequest{}, http.StatusBadRequest, err
	}
	pctBin, qmBin := h.proxmoxBins()
	if validated.GuestType == "lxc" && pctBin == "" {
		return ProxmoxConsoleRequest{}, http.StatusServiceUnavailable, fmt.Errorf("pct binary not found on host")
	}
	if validated.GuestType == "qemu" && qmBin == "" {
		return ProxmoxConsoleRequest{}, http.StatusServiceUnavailable, fmt.Errorf("qm binary not found on host")
	}
	return validated, 0, nil
}

func (h *Handler) ServeProxmoxWS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	vmid, _ := strconv.Atoi(strings.TrimSpace(q.Get("vmid")))
	req := ProxmoxConsoleRequest{
		GuestType:   q.Get("type"),
		VMID:        vmid,
		Mode:        q.Get("mode"),
		Shell:       q.Get("shell"),
		SerialIface: q.Get("iface"),
		Cols:        parseU16(q.Get("cols"), 120),
		Rows:        parseU16(q.Get("rows"), 36),
	}

	if strings.EqualFold(strings.TrimSpace(q.Get("protocol")), "mosh") {
		validated, status, err := h.ValidateMoshProxmoxAccess(req)
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		if !(validated.GuestType == "qemu" && validated.Mode == "vnc") {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			conn.SetReadLimit(maxWSMessageBytes)
			h.RunMoshProxmoxSession(conn, validated, q.Get("session_id"), parseU64(q.Get("last_seq"), 0))
			return
		}
	}

	validated, release, status, err := h.AcquireProxmoxSession(req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	defer release()

	var conn *websocket.Conn
	if validated.GuestType == "qemu" && validated.Mode == "vnc" {
		conn, err = vncUpgrader.Upgrade(w, r, nil)
	} else {
		conn, err = upgrader.Upgrade(w, r, nil)
	}
	if err != nil {
		return
	}
	conn.SetReadLimit(maxWSMessageBytes)
	h.RunProxmoxSession(conn, validated)
}

// RunMoshProxmoxSession creates or reattaches to a persistent Proxmox LXC/serial PTY session.
func (h *Handler) RunMoshProxmoxSession(conn WSConn, req ProxmoxConsoleRequest, sessionID string, lastSeq uint64) {
	validated, _, err := h.ValidateMoshProxmoxAccess(req)
	if err != nil {
		sendMoshErrorAndClose(conn, "invalid_request", err.Error())
		return
	}
	if validated.GuestType == "qemu" && validated.Mode == "vnc" {
		h.RunProxmoxSession(conn, validated)
		return
	}
	kind := "proxmox_lxc"
	target := fmt.Sprintf("lxc/%d", validated.VMID)
	if validated.GuestType == "qemu" {
		kind = "proxmox_serial"
		target = fmt.Sprintf("qemu/%d/%s", validated.VMID, validated.SerialIface)
	}
	sess, reattached, errCode, err := h.sessions.createOrGet(sessionCreateSpec{
		SessionID: sessionID,
		Kind:      kind,
		Target:    target,
		Cols:      validated.Cols,
		Rows:      validated.Rows,
		StartBackend: func(cols, rows uint16) (sessionBackend, error) {
			cmd, cmdErr := h.buildProxmoxCmd(validated)
			if cmdErr != nil {
				return nil, cmdErr
			}
			return startPTYBackend(cmd, cols, rows)
		},
	})
	if err != nil {
		sendMoshErrorAndClose(conn, errCode, err.Error())
		return
	}
	h.sessions.attach(sess, conn, lastSeq, validated.Cols, validated.Rows, reattached)
}

func (h *Handler) RunProxmoxSession(conn WSConn, req ProxmoxConsoleRequest) {
	validated, err := ValidateProxmoxConsoleRequest(req)
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[proxmox console validation error: %v]\r\n", err)))
		_ = conn.Close()
		return
	}
	cmd, err := h.buildProxmoxCmd(validated)
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[proxmox console setup error: %v]\r\n", err)))
		_ = conn.Close()
		return
	}

	if validated.GuestType == "qemu" && validated.Mode == "vnc" {
		h.runVNCSession(conn, cmd)
		return
	}
	h.runPTYSession(conn, cmd, validated.Cols, validated.Rows)
}

type cappedErrBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedErrBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.max - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedErrBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

func (h *Handler) runVNCSession(conn WSConn, cmd *exec.Cmd) {
	defer conn.Close()

	var writeMu sync.Mutex
	writeWS := func(msgType int, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(msgType, data)
	}

	// Raw pipes (never PTY) so RFB binary protocol bytes are never mangled.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[vnc stdin pipe error: %v]\r\n", err)))
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[vnc stdout pipe error: %v]\r\n", err)))
		return
	}
	errBuf := &cappedErrBuf{max: 4096}
	cmd.Stderr = errBuf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[vncproxy start error: %v]\r\n", err)))
		return
	}
	if cmd.Process != nil {
		resetChildOOMScoreAdj(cmd.Process.Pid)
	}

	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	idleDur := time.Duration(h.configSnapshot().IdleTimeoutMinutes) * time.Minute
	idleTimer := time.NewTimer(idleDur)
	defer idleTimer.Stop()

	doneCh := make(chan struct{})

	// stdout (RFB server) -> WebSocket binary frames
	go func() {
		defer close(doneCh)
		defer conn.Close()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				if werr := writeWS(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Idle watchdog
	go func() {
		select {
		case <-idleTimer.C:
			_ = conn.Close()
			_ = stdin.Close()
		case <-doneCh:
		}
	}()

	// WebSocket (noVNC client) -> stdin (RFB server)
	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		idleTimer.Reset(idleDur)
		if msgType == websocket.BinaryMessage {
			if _, werr := stdin.Write(raw); werr != nil {
				return
			}
			continue
		}
		// Ignore JSON control frames if any; raw non-JSON text can be ignored safely for VNC.
		var ctrl wsClientMsg
		if json.Unmarshal(raw, &ctrl) == nil && ctrl.Type != "" {
			continue
		}
		if len(raw) > 0 {
			if _, werr := stdin.Write(raw); werr != nil {
				return
			}
		}
	}
}
