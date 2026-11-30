package watchdog

import (
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCheckInterval  = 15 * time.Second
	defaultCleanupTimeout = 2 * time.Second
	maxStackDumpBytes     = 16 * 1024
)

// CheckFunc evaluates component health at `now` and returns (true, reason) on stall/failure.
type CheckFunc func(now time.Time) (unhealthy bool, reason string)

// Options configures a rescue Supervisor.
type Options struct {
	Enabled        bool
	CheckInterval  time.Duration
	NotifySocket   string
	WatchdogUsec   int64
	CleanupTimeout time.Duration
	OnCleanup      func()
	ExitFunc       func(code int)
	Logger         func(format string, args ...any)
}

// Supervisor periodically monitors agent subsystems, pings systemd SD_NOTIFY if present,
// and triggers a clean self-rescue exit so systemd Restart=always can recover stuck processes.
type Supervisor struct {
	enabled        bool
	interval       time.Duration
	notifySocket   string
	cleanupTimeout time.Duration
	onCleanup      func()
	exitFunc       func(code int)
	logger         func(format string, args ...any)
	checks         []CheckFunc
	rescueOnce     sync.Once
}

// SDNotify sends a systemd notification datagram (filesystem or @ abstract unix socket).
func SDNotify(socketPath, state string) error {
	sock := strings.TrimSpace(socketPath)
	if sock == "" {
		return nil
	}
	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	_, err = conn.Write([]byte(state))
	return err
}

// New constructs a Supervisor from Options and health check functions.
func New(opts Options, checks ...CheckFunc) *Supervisor {
	interval := opts.CheckInterval
	if interval <= 0 {
		interval = defaultCheckInterval
	}

	watchdogUsec := opts.WatchdogUsec
	if watchdogUsec <= 0 {
		if raw := strings.TrimSpace(os.Getenv("WATCHDOG_USEC")); raw != "" {
			if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
				watchdogUsec = parsed
			}
		}
	}
	if watchdogUsec > 0 {
		sdInterval := time.Duration(watchdogUsec) * time.Microsecond / 3
		if interval >= time.Second && sdInterval < time.Second {
			sdInterval = time.Second
		}
		if sdInterval > 0 && sdInterval < interval {
			interval = sdInterval
		}
	}

	notifySocket := strings.TrimSpace(opts.NotifySocket)
	if notifySocket == "" {
		notifySocket = strings.TrimSpace(os.Getenv("NOTIFY_SOCKET"))
	}

	cleanupTimeout := opts.CleanupTimeout
	if cleanupTimeout <= 0 {
		cleanupTimeout = defaultCleanupTimeout
	}

	exitFn := opts.ExitFunc
	if exitFn == nil {
		exitFn = os.Exit
	}

	loggerFn := opts.Logger
	if loggerFn == nil {
		loggerFn = log.Printf
	}

	filtered := make([]CheckFunc, 0, len(checks))
	for _, c := range checks {
		if c != nil {
			filtered = append(filtered, c)
		}
	}

	return &Supervisor{
		enabled:        opts.Enabled,
		interval:       interval,
		notifySocket:   notifySocket,
		cleanupTimeout: cleanupTimeout,
		onCleanup:      opts.OnCleanup,
		exitFunc:       exitFn,
		logger:         loggerFn,
		checks:         filtered,
	}
}

// NotifyEnabled reports whether a systemd NOTIFY_SOCKET target is configured.
func (s *Supervisor) NotifyEnabled() bool {
	return s.notifySocket != ""
}

// Interval returns the effective supervisor tick interval.
func (s *Supervisor) Interval() time.Duration {
	return s.interval
}

// Run executes the watchdog monitoring loop until stopCh closes or self-rescue triggers.
func (s *Supervisor) Run(stopCh <-chan struct{}) {
	if s.notifySocket != "" {
		_ = SDNotify(s.notifySocket, "READY=1\nSTATUS=hostops-agent running (watchdog active)")
	}

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			if s.notifySocket != "" {
				_ = SDNotify(s.notifySocket, "STOPPING=1")
			}
			return
		case now := <-ticker.C:
			if s.enabled {
				for _, chk := range s.checks {
					if unhealthy, reason := chk(now); unhealthy {
						s.triggerRescue(reason)
						return
					}
				}
			}
			if s.notifySocket != "" {
				_ = SDNotify(s.notifySocket, "WATCHDOG=1")
			}
		}
	}
}

func (s *Supervisor) triggerRescue(reason string) {
	s.rescueOnce.Do(func() {
		buf := make([]byte, maxStackDumpBytes)
		n := runtime.Stack(buf, true)
		s.logger("[WATCHDOG] Self-rescue triggered: %s (goroutines=%d)\n%s", reason, runtime.NumGoroutine(), string(buf[:n]))

		if s.notifySocket != "" {
			statusReason := reason
			if len(statusReason) > 200 {
				statusReason = statusReason[:200]
			}
			_ = SDNotify(s.notifySocket, "STATUS=Watchdog self-rescue: "+statusReason)
		}

		if s.onCleanup != nil {
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.onCleanup()
			}()
			select {
			case <-done:
			case <-time.After(s.cleanupTimeout):
				s.logger("[WATCHDOG] Cleanup hook timed out after %s; proceeding with exit", s.cleanupTimeout)
			}
		}

		s.exitFunc(1)
	})
}

// TelemetryStallCheck returns a CheckFunc that detects stalled telemetry sampling.
func TelemetryStallCheck(lastSampleFn func() time.Time, stallTimeout time.Duration) CheckFunc {
	return func(now time.Time) (bool, string) {
		if stallTimeout <= 0 || lastSampleFn == nil {
			return false, ""
		}
		last := lastSampleFn()
		if last.IsZero() {
			return false, ""
		}
		if elapsed := now.Sub(last); elapsed > stallTimeout {
			return true, fmt.Sprintf("telemetry sampler stalled for %s (limit %s)", elapsed.Round(time.Second), stallTimeout)
		}
		return false, ""
	}
}

// ReverseTunnelCheck returns a CheckFunc that detects reverse tunnel deadlocks and extended disconnects.
func ReverseTunnelCheck(
	snapshotFn func() (connected bool, lastProgress time.Time, disconnectedFor time.Duration),
	stallTimeout, maxDisconnected time.Duration,
) CheckFunc {
	return func(now time.Time) (bool, string) {
		if snapshotFn == nil {
			return false, ""
		}
		connected, lastProgress, discFor := snapshotFn()
		if stallTimeout > 0 && !lastProgress.IsZero() {
			if elapsed := now.Sub(lastProgress); elapsed > stallTimeout {
				return true, fmt.Sprintf("reverse tunnel loop stalled for %s without progress (limit %s)", elapsed.Round(time.Second), stallTimeout)
			}
		}
		if maxDisconnected > 0 && !connected && discFor >= maxDisconnected {
			return true, fmt.Sprintf("reverse tunnel continuously disconnected for %s (limit %s)", discFor.Round(time.Second), maxDisconnected)
		}
		return false, ""
	}
}
