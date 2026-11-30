package console

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
)

const (
	moshOutputChunkBytes = 32 * 1024
	moshLiveQueueDepth   = 256
	moshCtrlQueueDepth   = 64
)

var validSessionIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// IsValidSessionID reports whether id matches the allowed console session ID format.
func IsValidSessionID(id string) bool {
	return validSessionIDRe.MatchString(strings.TrimSpace(id))
}

func generateSessionID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "cs_" + hex.EncodeToString(buf[:]), nil
}

type sessionBackend interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(cols, rows uint16) error
	Close() error
}

type ptyBackend struct {
	ptmx      *os.File
	cmd       *exec.Cmd
	closeOnce sync.Once
	waitOnce  sync.Once
}

func startPTYBackend(cmd *exec.Cmd, cols, rows uint16) (*ptyBackend, error) {
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		return nil, err
	}
	if cmd.Process != nil {
		resetChildOOMScoreAdj(cmd.Process.Pid)
	}
	return &ptyBackend{ptmx: ptmx, cmd: cmd}, nil
}

func (b *ptyBackend) Read(p []byte) (int, error) {
	return b.ptmx.Read(p)
}

func (b *ptyBackend) Write(p []byte) (int, error) {
	return b.ptmx.Write(p)
}

func (b *ptyBackend) Resize(cols, rows uint16) error {
	c, r := clampConsoleDims(cols, rows)
	return pty.Setsize(b.ptmx, &pty.Winsize{Cols: c, Rows: r})
}

func (b *ptyBackend) Close() error {
	b.closeOnce.Do(func() {
		_ = b.ptmx.Close()
		if b.cmd != nil && b.cmd.Process != nil {
			_ = syscall.Kill(-b.cmd.Process.Pid, syscall.SIGKILL)
			_ = b.cmd.Process.Kill()
		}
		b.waitOnce.Do(func() {
			if b.cmd != nil {
				_ = b.cmd.Wait()
			}
		})
	})
	return nil
}

type dockerExecBackend struct {
	conn       net.Conn
	br         *bufio.Reader
	socketPath string
	execID     string
	closeOnce  sync.Once
}

func newDockerExecBackend(conn net.Conn, br *bufio.Reader, socketPath, execID string) *dockerExecBackend {
	return &dockerExecBackend{
		conn:       conn,
		br:         br,
		socketPath: socketPath,
		execID:     execID,
	}
}

func (b *dockerExecBackend) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func (b *dockerExecBackend) Write(p []byte) (int, error) {
	return b.conn.Write(p)
}

func (b *dockerExecBackend) Resize(cols, rows uint16) error {
	c, r := clampConsoleDims(cols, rows)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return resizeDockerExec(ctx, b.socketPath, b.execID, c, r)
}

func (b *dockerExecBackend) Close() error {
	var err error
	b.closeOnce.Do(func() {
		err = b.conn.Close()
	})
	return err
}

type moshClientMsg struct {
	Type      string `json:"type"`
	Seq       uint64 `json:"seq,omitempty"`
	Data      string `json:"data,omitempty"`
	Cols      uint16 `json:"cols,omitempty"`
	Rows      uint16 `json:"rows,omitempty"`
	OutputSeq uint64 `json:"output_seq,omitempty"`
	TS        int64  `json:"ts,omitempty"`
}

type moshOutputFrame struct {
	seq    uint64
	endSeq uint64
	data   []byte
}

// SessionInfo summarizes a live persistent console session for management APIs.
type SessionInfo struct {
	SessionID      string     `json:"session_id"`
	Kind           string     `json:"kind"`
	Target         string     `json:"target"`
	User           string     `json:"user,omitempty"`
	Cols           uint16     `json:"cols"`
	Rows           uint16     `json:"rows"`
	Attached       bool       `json:"attached"`
	CreatedAt      time.Time  `json:"created_at"`
	LastActivityAt time.Time  `json:"last_activity_at"`
	DetachedAt     *time.Time `json:"detached_at,omitempty"`
	BaseSeq        uint64     `json:"base_seq"`
	HeadSeq        uint64     `json:"head_seq"`
	BufferedBytes  int        `json:"buffered_bytes"`
	LastInputSeq   uint64     `json:"last_input_seq"`
}

type attachedClient struct {
	conn         WSConn
	liveCh       chan moshOutputFrame
	ctrlCh       chan any
	stopCh       chan struct{}
	supersededCh chan struct{}
	endedCh      chan struct{}
	doneCh       chan struct{}
	stopOnce     sync.Once
	endReason    string
	endDetail    string
	endMu        sync.Mutex
}

func newAttachedClient(conn WSConn) *attachedClient {
	return &attachedClient{
		conn:         conn,
		liveCh:       make(chan moshOutputFrame, moshLiveQueueDepth),
		ctrlCh:       make(chan any, moshCtrlQueueDepth),
		stopCh:       make(chan struct{}),
		supersededCh: make(chan struct{}),
		endedCh:      make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
}

func (c *attachedClient) closeDetach() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
		_ = c.conn.Close()
	})
}

func (c *attachedClient) closeSuperseded() {
	c.stopOnce.Do(func() {
		close(c.supersededCh)
		close(c.stopCh)
	})
}

func (c *attachedClient) closeEnded(reason, detail string) {
	c.endMu.Lock()
	c.endReason = reason
	c.endDetail = detail
	c.endMu.Unlock()
	c.stopOnce.Do(func() {
		close(c.endedCh)
		close(c.stopCh)
	})
}

func (c *attachedClient) sendCtrl(payload any) {
	select {
	case c.ctrlCh <- payload:
	case <-c.stopCh:
	default:
	}
}

func (c *attachedClient) writeJSON(payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.TextMessage, raw)
}

func (c *attachedClient) writeOutputChunks(data []byte, startSeq uint64, replay bool) error {
	offset := 0
	for offset < len(data) {
		end := offset + moshOutputChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		chunkStart := startSeq + uint64(offset)
		chunkEnd := startSeq + uint64(end)
		if err := c.writeJSON(map[string]any{
			"type":     "output",
			"seq":      chunkStart,
			"end_seq":  chunkEnd,
			"data_b64": base64.StdEncoding.EncodeToString(chunk),
			"replay":   replay,
		}); err != nil {
			return err
		}
		offset = end
	}
	return nil
}

func (c *attachedClient) writerLoop(readyMsg map[string]any, replayData []byte, replayStart, replayEnd uint64) {
	defer close(c.doneCh)
	defer func() { _ = c.conn.Close() }()

	if err := c.writeJSON(readyMsg); err != nil {
		c.closeDetach()
		return
	}
	if len(replayData) > 0 {
		if err := c.writeOutputChunks(replayData, replayStart, true); err != nil {
			c.closeDetach()
			return
		}
	}

	handleTerminalStop := func() {
		select {
		case <-c.supersededCh:
			_ = c.writeJSON(map[string]any{
				"type":   "superseded",
				"reason": "attached from another connection",
			})
			return
		case <-c.endedCh:
			c.endMu.Lock()
			reason := c.endReason
			detail := c.endDetail
			c.endMu.Unlock()
			_ = c.writeJSON(map[string]any{
				"type":   "session_ended",
				"reason": reason,
				"detail": detail,
			})
			return
		default:
			return
		}
	}

	for {
		select {
		case <-c.stopCh:
			handleTerminalStop()
			return
		case payload := <-c.ctrlCh:
			if err := c.writeJSON(payload); err != nil {
				c.closeDetach()
				return
			}
		case frame := <-c.liveCh:
			if frame.endSeq <= replayEnd {
				continue
			}
			if frame.seq < replayEnd {
				trim := int(replayEnd - frame.seq)
				if trim >= len(frame.data) {
					continue
				}
				frame.data = frame.data[trim:]
				frame.seq = replayEnd
			}
			if err := c.writeOutputChunks(frame.data, frame.seq, false); err != nil {
				c.closeDetach()
				return
			}
		}
	}
}

// PersistentSession holds a detached-resilient terminal backend and output buffer.
type PersistentSession struct {
	ID             string
	Kind           string
	Target         string
	User           string
	Cols           uint16
	Rows           uint16
	CreatedAt      time.Time
	LastActivityAt time.Time
	DetachedAt     *time.Time

	mu            sync.Mutex
	buf           *OutputRingBuffer
	lastInputSeq  uint64
	backend       sessionBackend
	attached      *attachedClient
	detachedTimer *time.Timer
	ended         bool
	endReason     string
	endDetail     string
	endedCh       chan struct{}
	releaseOnce   sync.Once
	releaseSlot   func()
	mgr           *SessionManager
}

// SessionManager manages persistent console sessions decoupled from WebSocket lifetimes.
type SessionManager struct {
	mu          sync.RWMutex
	sessions    map[string]*PersistentSession
	acquireSlot func() (func(), int, error)
	getConfig   func() (bufferKB int, detachedTimeoutMinutes int)
}

// NewSessionManager creates a manager backed by the handler's slot allocator and config snapshot.
func NewSessionManager(
	acquireSlot func() (func(), int, error),
	getConfig func() (bufferKB int, detachedTimeoutMinutes int),
) *SessionManager {
	return &SessionManager{
		sessions:    make(map[string]*PersistentSession),
		acquireSlot: acquireSlot,
		getConfig:   getConfig,
	}
}

type sessionCreateSpec struct {
	SessionID    string
	Kind         string
	Target       string
	User         string
	Cols         uint16
	Rows         uint16
	StartBackend func(cols, rows uint16) (sessionBackend, error)
}

func (m *SessionManager) createOrGet(spec sessionCreateSpec) (sess *PersistentSession, reattached bool, errCode string, err error) {
	reqID := strings.TrimSpace(spec.SessionID)
	if reqID != "" {
		if !IsValidSessionID(reqID) {
			return nil, false, "invalid_session_id", fmt.Errorf("invalid session_id %q", reqID)
		}
		m.mu.RLock()
		existing := m.sessions[reqID]
		m.mu.RUnlock()
		if existing == nil {
			return nil, false, "session_not_found", fmt.Errorf("console session %q not found", reqID)
		}
		existing.mu.Lock()
		ended := existing.ended
		kind := existing.Kind
		target := existing.Target
		sessUser := existing.User
		existing.mu.Unlock()
		if ended {
			return nil, false, "session_not_found", fmt.Errorf("console session %q already ended", reqID)
		}
		if kind != spec.Kind {
			return nil, false, "session_mismatch", fmt.Errorf("session %q belongs to %s, not %s", reqID, kind, spec.Kind)
		}
		if spec.Kind != "host" && spec.Target != "" && target != spec.Target {
			return nil, false, "session_mismatch", fmt.Errorf("session %q belongs to target %q", reqID, target)
		}
		if spec.User != "" && sessUser != "" && sessUser != spec.User {
			return nil, false, "session_forbidden", fmt.Errorf("session %q belongs to another user", reqID)
		}
		return existing, true, "", nil
	}

	release, status, slotErr := m.acquireSlot()
	if slotErr != nil {
		code := "console_disabled"
		if status == http.StatusTooManyRequests {
			code = "max_sessions"
		}
		return nil, false, code, slotErr
	}

	cols, rows := clampConsoleDims(spec.Cols, spec.Rows)
	backend, startErr := spec.StartBackend(cols, rows)
	if startErr != nil {
		release()
		return nil, false, "start_failed", startErr
	}

	sid, idErr := generateSessionID()
	if idErr != nil {
		_ = backend.Close()
		release()
		return nil, false, "internal_error", idErr
	}

	bufKB, _ := m.getConfig()
	if bufKB <= 0 {
		bufKB = 512
	}
	now := time.Now().UTC()
	sess = &PersistentSession{
		ID:             sid,
		Kind:           spec.Kind,
		Target:         spec.Target,
		User:           spec.User,
		Cols:           cols,
		Rows:           rows,
		CreatedAt:      now,
		LastActivityAt: now,
		buf:            NewOutputRingBuffer(bufKB * 1024),
		backend:        backend,
		endedCh:        make(chan struct{}),
		releaseSlot:    release,
		mgr:            m,
	}

	m.mu.Lock()
	m.sessions[sid] = sess
	m.mu.Unlock()

	go sess.readLoop()
	return sess, false, "", nil
}

func (s *PersistentSession) readLoop() {
	buf := make([]byte, 16*1024)
	for {
		n, err := s.backend.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])

			s.mu.Lock()
			if !s.ended {
				startSeq, endSeq := s.buf.Write(chunk)
				s.LastActivityAt = time.Now().UTC()
				if ac := s.attached; ac != nil {
					select {
					case ac.liveCh <- moshOutputFrame{seq: startSeq, endSeq: endSeq, data: chunk}:
					default:
						// Drop slow client attachment rather than blocking the PTY reader.
						s.attached = nil
						now := time.Now().UTC()
						s.DetachedAt = &now
						s.startDetachedTimerLocked()
						ac.closeDetach()
					}
				}
			}
			s.mu.Unlock()
		}
		if err != nil {
			detail := ""
			if err != io.EOF {
				detail = err.Error()
			}
			s.mgr.finishSession(s.ID, "exited", detail)
			return
		}
	}
}

func (s *PersistentSession) startDetachedTimerLocked() {
	if s.detachedTimer != nil {
		s.detachedTimer.Stop()
		s.detachedTimer = nil
	}
	if s.ended || s.attached != nil || s.mgr == nil {
		return
	}
	_, timeoutMins := s.mgr.getConfig()
	if timeoutMins <= 0 {
		return
	}
	sid := s.ID
	mgr := s.mgr
	s.detachedTimer = time.AfterFunc(time.Duration(timeoutMins)*time.Minute, func() {
		mgr.finishSession(sid, "timeout", "detached session timeout exceeded")
	})
}

func (s *PersistentSession) stopDetachedTimerLocked() {
	if s.detachedTimer != nil {
		s.detachedTimer.Stop()
		s.detachedTimer = nil
	}
}

func (m *SessionManager) finishSession(id, reason, detail string) bool {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if ok {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if !ok || sess == nil {
		return false
	}

	sess.mu.Lock()
	if sess.ended {
		sess.mu.Unlock()
		return false
	}
	sess.ended = true
	sess.endReason = reason
	sess.endDetail = detail
	sess.stopDetachedTimerLocked()
	ac := sess.attached
	sess.attached = nil
	close(sess.endedCh)
	sess.mu.Unlock()

	_ = sess.backend.Close()
	sess.releaseOnce.Do(func() {
		if sess.releaseSlot != nil {
			sess.releaseSlot()
		}
	})
	if ac != nil {
		ac.closeEnded(reason, detail)
		<-ac.doneCh
	}
	return true
}

// Terminate explicitly kills a persistent session by ID.
func (m *SessionManager) Terminate(id, reason, detail string) bool {
	if reason == "" {
		reason = "terminated"
	}
	return m.finishSession(strings.TrimSpace(id), reason, detail)
}

// Shutdown terminates all active persistent sessions (used on agent exit).
func (m *SessionManager) Shutdown() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.RUnlock()

	for _, id := range ids {
		m.finishSession(id, "shutdown", "agent shutting down")
	}
}

// List returns metadata for all live persistent sessions ordered newest-first.
func (m *SessionManager) List() []SessionInfo {
	m.mu.RLock()
	sessions := make([]*PersistentSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.RUnlock()

	out := make([]SessionInfo, 0, len(sessions))
	for _, s := range sessions {
		s.mu.Lock()
		if s.ended {
			s.mu.Unlock()
			continue
		}
		baseSeq, headSeq, bufBytes := s.buf.Bounds()
		var detCopy *time.Time
		if s.DetachedAt != nil {
			t := *s.DetachedAt
			detCopy = &t
		}
		info := SessionInfo{
			SessionID:      s.ID,
			Kind:           s.Kind,
			Target:         s.Target,
			User:           s.User,
			Cols:           s.Cols,
			Rows:           s.Rows,
			Attached:       s.attached != nil,
			CreatedAt:      s.CreatedAt,
			LastActivityAt: s.LastActivityAt,
			DetachedAt:     detCopy,
			BaseSeq:        baseSeq,
			HeadSeq:        headSeq,
			BufferedBytes:  bufBytes,
			LastInputSeq:   s.lastInputSeq,
		}
		s.mu.Unlock()
		out = append(out, info)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func sendMoshErrorAndClose(conn WSConn, code, message string) {
	payload, _ := json.Marshal(map[string]any{
		"type":    "error",
		"code":    code,
		"message": message,
	})
	_ = conn.WriteMessage(websocket.TextMessage, payload)
	_ = conn.Close()
}

func (m *SessionManager) attach(sess *PersistentSession, conn WSConn, lastSeq uint64, cols, rows uint16, reattached bool) {
	if cols > 0 && rows > 0 {
		c, r := clampConsoleDims(cols, rows)
		sess.mu.Lock()
		changed := !sess.ended && (sess.Cols != c || sess.Rows != r)
		if !sess.ended {
			sess.Cols = c
			sess.Rows = r
		}
		sess.mu.Unlock()
		if changed {
			_ = sess.backend.Resize(c, r)
		}
	}

	ac := newAttachedClient(conn)

	sess.mu.Lock()
	if sess.ended {
		reason := sess.endReason
		detail := sess.endDetail
		sess.mu.Unlock()
		payload, _ := json.Marshal(map[string]any{
			"type":   "session_ended",
			"reason": reason,
			"detail": detail,
		})
		_ = conn.WriteMessage(websocket.TextMessage, payload)
		_ = conn.Close()
		return
	}

	prev := sess.attached
	sess.attached = ac
	sess.DetachedAt = nil
	sess.stopDetachedTimerLocked()

	baseSeq, headSeq, _ := sess.buf.Bounds()
	replayData, replayStart, replayEnd, truncated := sess.buf.ReadSince(lastSeq)
	lastIn := sess.lastInputSeq
	readyMsg := map[string]any{
		"type":           "session_ready",
		"session_id":     sess.ID,
		"kind":           sess.Kind,
		"target":         sess.Target,
		"user":           sess.User,
		"reattached":     reattached,
		"cols":           sess.Cols,
		"rows":           sess.Rows,
		"base_seq":       baseSeq,
		"head_seq":       headSeq,
		"last_input_seq": lastIn,
		"truncated":      truncated,
	}
	sess.mu.Unlock()

	if prev != nil {
		prev.closeSuperseded()
	}

	go ac.writerLoop(readyMsg, replayData, replayStart, replayEnd)

	defer func() {
		sess.mu.Lock()
		if sess.attached == ac {
			sess.attached = nil
			if !sess.ended {
				now := time.Now().UTC()
				sess.DetachedAt = &now
				sess.startDetachedTimerLocked()
			}
		}
		sess.mu.Unlock()
		ac.closeDetach()
		<-ac.doneCh
	}()

	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType == websocket.BinaryMessage {
			if len(raw) > 0 {
				if _, werr := sess.backend.Write(raw); werr != nil {
					return
				}
			}
			continue
		}

		var msg moshClientMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			if len(raw) > 0 {
				if _, werr := sess.backend.Write(raw); werr != nil {
					return
				}
			}
			continue
		}

		switch msg.Type {
		case "input":
			sess.mu.Lock()
			alreadyApplied := msg.Seq > 0 && msg.Seq <= sess.lastInputSeq
			curInSeq := sess.lastInputSeq
			sess.mu.Unlock()

			if alreadyApplied {
				ac.sendCtrl(map[string]any{"type": "ack", "input_seq": curInSeq})
				continue
			}

			if msg.Data != "" {
				if _, werr := sess.backend.Write([]byte(msg.Data)); werr != nil {
					return
				}
			}
			sess.mu.Lock()
			if msg.Seq > sess.lastInputSeq {
				sess.lastInputSeq = msg.Seq
			}
			sess.LastActivityAt = time.Now().UTC()
			ackSeq := sess.lastInputSeq
			sess.mu.Unlock()
			if msg.Seq > 0 {
				ac.sendCtrl(map[string]any{"type": "ack", "input_seq": ackSeq})
			}

		case "resize":
			if msg.Cols > 0 && msg.Rows > 0 {
				c, r := clampConsoleDims(msg.Cols, msg.Rows)
				sess.mu.Lock()
				sess.Cols = c
				sess.Rows = r
				sess.LastActivityAt = time.Now().UTC()
				sess.mu.Unlock()
				_ = sess.backend.Resize(c, r)
			}

		case "ack":
			sess.mu.Lock()
			sess.LastActivityAt = time.Now().UTC()
			sess.mu.Unlock()

		case "ping":
			ac.sendCtrl(map[string]any{
				"type":      "pong",
				"ts":        msg.TS,
				"server_ts": time.Now().UnixMilli(),
			})

		case "detach":
			return

		case "terminate":
			m.Terminate(sess.ID, "terminated", "terminated by client")
			return
		}
	}
}
