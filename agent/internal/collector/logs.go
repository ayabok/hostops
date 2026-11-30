package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hostops-agent/internal/config"
)

const (
	maxJournalOutputBytes = 16 * 1024 * 1024
	maxJournalStderrBytes = 8 * 1024
	maxTailLineBytes      = 1024 * 1024
)

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.max <= 0 {
		return len(p), nil
	}
	remain := l.max - l.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = l.buf.Write(p[:remain])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

var (
	validUnitRe = regexp.MustCompile(`^[a-zA-Z0-9_.@:][a-zA-Z0-9_.@:-]{0,255}$`)
	validPrioRe = regexp.MustCompile(`^([0-7]|emerg|alert|crit|err|warning|notice|info|debug)(\.\.([0-7]|emerg|alert|crit|err|warning|notice|info|debug))?$`)
)

func ValidateJournalQuery(q LogQuery) error {
	if q.Unit != "" && !validUnitRe.MatchString(q.Unit) {
		return fmt.Errorf("invalid journald unit %q", q.Unit)
	}
	if q.Priority != "" && !validPrioRe.MatchString(strings.ToLower(q.Priority)) {
		return fmt.Errorf("invalid journald priority %q", q.Priority)
	}
	for label, val := range map[string]string{"since": q.Since, "until": q.Until} {
		if val == "" {
			continue
		}
		if len(val) > 64 || strings.HasPrefix(val, "-") || strings.ContainsAny(val, "\x00\r\n") {
			return fmt.Errorf("invalid journald %s value", label)
		}
	}
	if q.Query != "" {
		if len(q.Query) > 256 || strings.ContainsAny(q.Query, "\x00\r\n") {
			return fmt.Errorf("invalid journald query")
		}
	}
	return nil
}

type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Unit      string `json:"unit"`
	Priority  string `json:"priority"`
	PID       string `json:"pid"`
	Message   string `json:"message"`
}

type LogQuery struct {
	Source   string
	Unit     string
	Priority string
	Query    string
	Since    string
	Until    string
	Path     string
	Limit    int
}

func SearchLogs(ctx context.Context, cfg *config.LogsConfig, q LogQuery) ([]LogEntry, error) {
	if q.Limit <= 0 || q.Limit > 2000 {
		q.Limit = 200
	}
	if q.Source == "file" {
		return searchFileLogs(cfg, q)
	}
	if !cfg.EnableJournald {
		return nil, fmt.Errorf("journald log access is disabled in agent config")
	}
	return searchJournald(ctx, q)
}

func searchJournald(ctx context.Context, q LogQuery) ([]LogEntry, error) {
	if err := ValidateJournalQuery(q); err != nil {
		return nil, err
	}
	args := []string{"--output=json", "--no-pager", "-n", strconv.Itoa(q.Limit)}
	if q.Unit != "" {
		args = append(args, "--unit="+q.Unit)
	}
	if q.Priority != "" {
		args = append(args, "--priority="+q.Priority)
	}
	if q.Since != "" {
		args = append(args, "--since="+q.Since)
	}
	if q.Until != "" {
		args = append(args, "--until="+q.Until)
	}
	if q.Query != "" {
		args = append(args, "--grep="+q.Query)
	}

	cmd := exec.CommandContext(ctx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderrBuf := &limitedBuffer{max: maxJournalStderrBytes}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if cmd.Process != nil {
		resetChildOOMScoreAdj(cmd.Process.Pid)
	}

	entries := []LogEntry{}
	scanner := bufio.NewScanner(io.LimitReader(stdout, maxJournalOutputBytes))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	sawBytes := false
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) > 0 {
			sawBytes = true
		}
		if e, ok := parseJournalJSONLine(line); ok {
			entries = append(entries, e)
		}
	}
	scanErr := scanner.Err()
	_ = stdout.Close()
	waitErr := cmd.Wait()
	if scanErr != nil {
		return nil, scanErr
	}
	if waitErr != nil {
		// journalctl exits 1 if --grep matches nothing in some versions; treat empty stdout cleanly
		if !sawBytes && len(entries) == 0 {
			if msg := strings.TrimSpace(stderrBuf.String()); msg != "" {
				return nil, fmt.Errorf("journalctl: %s", msg)
			}
			return []LogEntry{}, nil
		}
	}
	return entries, nil
}

func parseJournalJSONLine(line []byte) (LogEntry, bool) {
	var raw map[string]any
	if err := json.Unmarshal(line, &raw); err != nil {
		return LogEntry{}, false
	}
	ts := ""
	if usStr, ok := raw["__REALTIME_TIMESTAMP"].(string); ok {
		if us, err := strconv.ParseInt(usStr, 10, 64); err == nil {
			ts = time.UnixMicro(us).UTC().Format(time.RFC3339)
		}
	}
	msg := ""
	switch v := raw["MESSAGE"].(type) {
	case string:
		msg = v
	case []any:
		b := make([]byte, 0, len(v))
		for _, n := range v {
			if f, ok := n.(float64); ok {
				b = append(b, byte(f))
			}
		}
		msg = string(b)
	}
	unit, _ := raw["_SYSTEMD_UNIT"].(string)
	if unit == "" {
		unit, _ = raw["SYSLOG_IDENTIFIER"].(string)
	}
	prio, _ := raw["PRIORITY"].(string)
	pid, _ := raw["_PID"].(string)
	return LogEntry{
		Timestamp: ts,
		Unit:      unit,
		Priority:  prio,
		PID:       pid,
		Message:   msg,
	}, true
}

func ValidateAllowedFilePath(cfg *config.LogsConfig, targetPath string) (string, error) {
	if targetPath == "" {
		return "", fmt.Errorf("path is required for file log source")
	}
	cleaned := filepath.Clean(targetPath)
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid log path: %w", err)
	}
	resolvedDirOfTarget := filepath.Dir(resolved)
	for _, pattern := range cfg.AllowedPaths {
		dirPattern := filepath.Dir(pattern)
		resolvedDir, err := filepath.EvalSymlinks(dirPattern)
		if err != nil {
			continue
		}
		if resolvedDirOfTarget != resolvedDir {
			continue
		}
		resolvedPattern := filepath.Join(resolvedDir, filepath.Base(pattern))
		matched, err := filepath.Match(resolvedPattern, resolved)
		if err == nil && matched {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("access denied: %q is not in logs.allowed_paths", targetPath)
}

func openAllowedLogFile(cfg *config.LogsConfig, targetPath string) (*os.File, string, error) {
	resolved, err := ValidateAllowedFilePath(cfg, targetPath)
	if err != nil {
		return nil, "", err
	}
	fd, err := syscall.Open(resolved, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	f := os.NewFile(uintptr(fd), resolved)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", fmt.Errorf("log path %q is not a regular file", targetPath)
	}
	return f, resolved, nil
}

func searchFileLogs(cfg *config.LogsConfig, q LogQuery) ([]LogEntry, error) {
	f, resolved, err := openAllowedLogFile(cfg, q.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read up to last 4MB for responsiveness
	if st, err := f.Stat(); err == nil && st.Size() > 4*1024*1024 {
		_, _ = f.Seek(st.Size()-4*1024*1024, io.SeekStart)
	}

	ring := make([]LogEntry, q.Limit)
	head := 0
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	qLower := strings.ToLower(q.Query)
	unitName := filepath.Base(resolved)
	for scanner.Scan() {
		line := scanner.Text()
		if qLower != "" && !strings.Contains(strings.ToLower(line), qLower) {
			continue
		}
		ring[head] = LogEntry{
			Unit:    unitName,
			Message: line,
		}
		head = (head + 1) % q.Limit
		if count < q.Limit {
			count++
		}
	}
	out := make([]LogEntry, 0, count)
	if count > 0 {
		start := (head - count + q.Limit) % q.Limit
		for i := 0; i < count; i++ {
			idx := (start + i) % q.Limit
			out = append(out, ring[idx])
		}
	}
	return out, nil
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if err == io.EOF && buf.Len() > 0 {
				return buf.String(), nil
			}
			return "", err
		}
		if buf.Len() < maxBytes {
			remain := maxBytes - buf.Len()
			if len(chunk) > remain {
				buf.Write(chunk[:remain])
			} else {
				buf.Write(chunk)
			}
		}
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

func TailLogs(ctx context.Context, cfg *config.LogsConfig, q LogQuery, send func(LogEntry) error) error {
	if q.Source == "file" {
		f, resolved, err := openAllowedLogFile(cfg, q.Path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, _ = f.Seek(0, io.SeekEnd)
		reader := bufio.NewReaderSize(f, 64*1024)
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		for {
			line, err := readBoundedLine(reader, maxTailLineBytes)
			if err == nil {
				if err := send(LogEntry{
					Timestamp: time.Now().UTC().Format(time.RFC3339),
					Unit:      filepath.Base(resolved),
					Message:   strings.TrimRight(line, "\r\n"),
				}); err != nil {
					return err
				}
				continue
			}
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
			}
		}
	}

	if !cfg.EnableJournald {
		return fmt.Errorf("journald disabled")
	}
	if err := ValidateJournalQuery(q); err != nil {
		return err
	}
	args := []string{"-f", "-n", "25", "--output=json", "--no-pager"}
	if q.Unit != "" {
		args = append(args, "--unit="+q.Unit)
	}
	if q.Priority != "" {
		args = append(args, "--priority="+q.Priority)
	}
	cmdCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		resetChildOOMScoreAdj(cmd.Process.Pid)
	}
	defer func() {
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		if e, ok := parseJournalJSONLine(scanner.Bytes()); ok {
			if err := send(e); err != nil {
				return err
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return scanner.Err()
}

func resetChildOOMScoreAdj(pid int) {
	if pid <= 0 {
		return
	}
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("0\n"), 0o644)
}
