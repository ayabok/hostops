package console

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
	"hostops-agent/internal/config"
)

const maxWSMessageBytes = 64 * 1024

type Handler struct {
	cfgMu            sync.RWMutex
	cfg              config.ConsoleConfig
	dockerSocketPath string
	pctBin           string
	qmBin            string
	activeSessions   atomic.Int32
	sessions         *SessionManager
}

type WSConn interface {
	ReadMessage() (messageType int, p []byte, err error)
	WriteMessage(messageType int, data []byte) error
	Close() error
}

func NewHandler(cfg *config.ConsoleConfig) *Handler {
	h := &Handler{
		pctBin: resolveExecutable("/usr/sbin/pct", "pct"),
		qmBin:  resolveExecutable("/usr/sbin/qm", "qm"),
	}
	if cfg != nil {
		h.UpdateConfig(*cfg)
	}
	h.sessions = NewSessionManager(
		h.acquireSessionSlot,
		func() (int, int) {
			snap := h.configSnapshot()
			return snap.BufferKB, snap.DetachedTimeoutMinutes
		},
	)
	return h
}

// Shutdown terminates all persistent console sessions during agent shutdown.
func (h *Handler) Shutdown() {
	if h.sessions != nil {
		h.sessions.Shutdown()
	}
}

func resolveExecutable(preferred, name string) string {
	if preferred != "" {
		if fi, err := os.Stat(preferred); err == nil && !fi.IsDir() {
			return preferred
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// SetDockerSocketPath overrides the Docker Unix socket path used by Docker console sessions.
func (h *Handler) SetDockerSocketPath(path string) {
	h.cfgMu.Lock()
	h.dockerSocketPath = strings.TrimSpace(path)
	h.cfgMu.Unlock()
}

// SetProxmoxBins overrides the pct and qm executable paths (primarily for testing).
func (h *Handler) SetProxmoxBins(pctBin, qmBin string) {
	h.cfgMu.Lock()
	h.pctBin = strings.TrimSpace(pctBin)
	h.qmBin = strings.TrimSpace(qmBin)
	h.cfgMu.Unlock()
}

func (h *Handler) proxmoxBins() (string, string) {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.pctBin, h.qmBin
}

func (h *Handler) resolveDockerSocketPath() string {
	h.cfgMu.RLock()
	explicit := h.dockerSocketPath
	h.cfgMu.RUnlock()
	if explicit != "" {
		return strings.TrimPrefix(explicit, "unix://")
	}
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
		if p := strings.TrimSpace(strings.TrimPrefix(dh, "unix://")); p != "" {
			return p
		}
	}
	return "/var/run/docker.sock"
}

func (h *Handler) configSnapshot() config.ConsoleConfig {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	cp := h.cfg
	if h.cfg.AllowedUsers != nil {
		cp.AllowedUsers = append([]string(nil), h.cfg.AllowedUsers...)
	}
	return cp
}

// UpdateConfig atomically swaps the console configuration snapshot.
func (h *Handler) UpdateConfig(cfg config.ConsoleConfig) {
	cp := cfg
	if cfg.AllowedUsers != nil {
		cp.AllowedUsers = append([]string(nil), cfg.AllowedUsers...)
	}
	h.cfgMu.Lock()
	h.cfg = cp
	h.cfgMu.Unlock()
}

type wsClientMsg struct {
	Type string `json:"type"`
	Data string `json:"data"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

func checkSameOriginOrNoOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

var upgrader = websocket.Upgrader{
	CheckOrigin: checkSameOriginOrNoOrigin,
}

func (h *Handler) acquireSessionSlot() (func(), int, error) {
	cfg := h.configSnapshot()
	if !cfg.Enabled {
		return nil, http.StatusForbidden, fmt.Errorf("remote console disabled")
	}
	if int(h.activeSessions.Add(1)) > cfg.MaxSessions {
		h.activeSessions.Add(-1)
		return nil, http.StatusTooManyRequests, fmt.Errorf("max console sessions reached")
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			h.activeSessions.Add(-1)
		})
	}
	return release, 0, nil
}

func (h *Handler) AcquireSession(requestedUser string) (string, func(), int, error) {
	cfg := h.configSnapshot()
	if !cfg.Enabled {
		return "", nil, http.StatusForbidden, fmt.Errorf("remote console disabled")
	}
	targetUser, err := h.resolveTargetUserWithConfig(cfg, requestedUser)
	if err != nil {
		return "", nil, http.StatusForbidden, err
	}
	release, status, err := h.acquireSessionSlot()
	if err != nil {
		return "", nil, status, err
	}
	return targetUser, release, 0, nil
}

// MoshHostRequest describes a persistent host shell console connection.
type MoshHostRequest struct {
	SessionID string
	LastSeq   uint64
	User      string
	Cols      uint16
	Rows      uint16
}

// ValidateMoshHostAccess verifies console is enabled and resolves the requested OS user.
func (h *Handler) ValidateMoshHostAccess(requestedUser string) (string, int, error) {
	cfg := h.configSnapshot()
	if !cfg.Enabled {
		return "", http.StatusForbidden, fmt.Errorf("remote console disabled")
	}
	targetUser, err := h.resolveTargetUserWithConfig(cfg, requestedUser)
	if err != nil {
		return "", http.StatusForbidden, err
	}
	return targetUser, 0, nil
}

func (h *Handler) ServeWS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cols := parseU16(q.Get("cols"), 120)
	rows := parseU16(q.Get("rows"), 36)

	if strings.EqualFold(strings.TrimSpace(q.Get("protocol")), "mosh") {
		targetUser, status, err := h.ValidateMoshHostAccess(q.Get("user"))
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn.SetReadLimit(maxWSMessageBytes)
		h.RunMoshHostSession(conn, MoshHostRequest{
			SessionID: q.Get("session_id"),
			LastSeq:   parseU64(q.Get("last_seq"), 0),
			User:      targetUser,
			Cols:      cols,
			Rows:      rows,
		})
		return
	}

	targetUser, release, status, err := h.AcquireSession(q.Get("user"))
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
	h.RunSession(conn, targetUser, cols, rows)
}

// RunMoshHostSession creates or reattaches to a persistent host PTY session.
func (h *Handler) RunMoshHostSession(conn WSConn, req MoshHostRequest) {
	targetUser, _, err := h.ValidateMoshHostAccess(req.User)
	if err != nil {
		sendMoshErrorAndClose(conn, "forbidden", err.Error())
		return
	}
	displayTarget := targetUser
	if displayTarget == "" {
		displayTarget = "default"
	}
	sess, reattached, errCode, err := h.sessions.createOrGet(sessionCreateSpec{
		SessionID: req.SessionID,
		Kind:      "host",
		Target:    displayTarget,
		User:      targetUser,
		Cols:      req.Cols,
		Rows:      req.Rows,
		StartBackend: func(cols, rows uint16) (sessionBackend, error) {
			cmd, cmdErr := h.buildShellCmd(targetUser)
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
	h.sessions.attach(sess, conn, req.LastSeq, req.Cols, req.Rows, reattached)
}

// ServeSessionsHTTP returns active and detached persistent console sessions as JSON.
func (h *Handler) ServeSessionsHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sessions := h.sessions.List()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sessions": sessions,
	})
}

// ServeSessionDetailHTTP handles DELETE /api/v1/console/sessions/{session_id}.
func (h *Handler) ServeSessionDetailHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := strings.TrimPrefix(r.URL.Path, "/api/v1/console/sessions/")
	sid = strings.Trim(sid, "/")
	if sid == "" || strings.Contains(sid, "/") || !IsValidSessionID(sid) {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}
	if !h.sessions.Terminate(sid, "terminated", "terminated via API") {
		http.Error(w, "console session not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"terminated": true,
		"session_id": sid,
	})
}

func (h *Handler) RunSession(conn WSConn, targetUser string, cols, rows uint16) {
	cmd, err := h.buildShellCmd(targetUser)
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[shell setup error: %v]\r\n", err)))
		_ = conn.Close()
		return
	}
	h.runPTYSession(conn, cmd, cols, rows)
}

func (h *Handler) runPTYSession(conn WSConn, cmd *exec.Cmd, cols, rows uint16) {
	defer conn.Close()

	var writeMu sync.Mutex
	writeWS := func(msgType int, data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(msgType, data)
	}

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[pty start error: %v]\r\n", err)))
		return
	}
	if cmd.Process != nil {
		// Prevent child shells from inheriting the agent's negative OOMScoreAdjust.
		resetChildOOMScoreAdj(cmd.Process.Pid)
	}
	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			// Kill the entire process group created by PTY setsid, then the leader as fallback.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	idleDur := time.Duration(h.configSnapshot().IdleTimeoutMinutes) * time.Minute
	idleTimer := time.NewTimer(idleDur)
	defer idleTimer.Stop()

	doneCh := make(chan struct{})

	// PTY -> WebSocket
	go func() {
		defer close(doneCh)
		defer conn.Close()
		buf := make([]byte, 16*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if werr := writeWS(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					_ = writeWS(websocket.TextMessage, []byte(fmt.Sprintf("\r\n[pty closed: %v]\r\n", err)))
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
			_ = ptmx.Close()
		case <-doneCh:
		}
	}()

	// WebSocket -> PTY
	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		idleTimer.Reset(idleDur)
		if msgType == websocket.BinaryMessage {
			if _, err := ptmx.Write(raw); err != nil {
				return
			}
			continue
		}
		var msg wsClientMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			if _, werr := ptmx.Write(raw); werr != nil {
				return
			}
			continue
		}
		switch msg.Type {
		case "input":
			if _, err := ptmx.Write([]byte(msg.Data)); err != nil {
				return
			}
		case "resize":
			if msg.Cols > 0 && msg.Rows > 0 {
				_ = pty.Setsize(ptmx, &pty.Winsize{Cols: msg.Cols, Rows: msg.Rows})
			}
		}
	}
}

func (h *Handler) resolveTargetUser(requestedUser string) (string, error) {
	return h.resolveTargetUserWithConfig(h.configSnapshot(), requestedUser)
}

func (h *Handler) resolveTargetUserWithConfig(cfg config.ConsoleConfig, requestedUser string) (string, error) {
	req := strings.TrimSpace(requestedUser)
	if req == "" {
		return strings.TrimSpace(cfg.User), nil
	}
	if !cfg.IsUserAllowed(req) {
		return "", fmt.Errorf("console user %q is not allowed", req)
	}
	return req, nil
}

func (h *Handler) buildShellCmd(targetUser string) (*exec.Cmd, error) {
	return h.buildShellCmdWithEUID(os.Geteuid(), targetUser)
}

func (h *Handler) buildShellCmdWithEUID(euid int, targetUser string) (*exec.Cmd, error) {
	cfg := h.configSnapshot()
	shell := strings.TrimSpace(cfg.Shell)
	if shell == "" {
		shell = "/bin/bash"
	}
	targetUser = strings.TrimSpace(targetUser)
	if targetUser == "" {
		targetUser = strings.TrimSpace(cfg.User)
	}
	if euid == 0 && targetUser == "" {
		return nil, fmt.Errorf("console.user must be configured when agent runs as root")
	}

	cmd := exec.Command(shell, "-l")
	env := []string{
		"TERM=xterm-256color",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}

	if targetUser != "" && euid == 0 {
		u, err := user.Lookup(targetUser)
		if err != nil {
			return nil, fmt.Errorf("lookup user %q: %w", targetUser, err)
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return nil, err
		}
		gid, err := strconv.ParseUint(u.Gid, 10, 32)
		if err != nil {
			return nil, err
		}
		var groups []uint32
		if gids, gerr := u.GroupIds(); gerr == nil {
			for _, gStr := range gids {
				if parsedGid, perr := strconv.ParseUint(gStr, 10, 32); perr == nil {
					groups = append(groups, uint32(parsedGid))
				}
			}
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(uid),
				Gid:    uint32(gid),
				Groups: groups,
			},
		}
		cmd.Dir = u.HomeDir
		env = append(env, "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	} else {
		if targetUser != "" {
			cur, err := user.Current()
			if err != nil || cur.Username != targetUser {
				return nil, fmt.Errorf("cannot switch to console.user %q without root privileges", targetUser)
			}
		}
		if home, err := os.UserHomeDir(); err == nil {
			cmd.Dir = home
			env = append(env, "HOME="+home)
		}
	}
	cmd.Env = env
	return cmd, nil
}

func parseU16(s string, def uint16) uint16 {
	if s == "" {
		return def
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil || v == 0 {
		return def
	}
	return uint16(v)
}

func parseU64(s string, def uint64) uint64 {
	if s == "" {
		return def
	}
	v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return def
	}
	return v
}

func resetChildOOMScoreAdj(pid int) {
	if pid <= 0 {
		return
	}
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("0\n"), 0o644)
}
