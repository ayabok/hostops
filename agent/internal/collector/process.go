package collector

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxCmdlineBytes    = 8 * 1024
	maxUIDCacheEntries = 1024
)

type ProcessInfo struct {
	PID          int     `json:"pid"`
	PPID         int     `json:"ppid"`
	User         string  `json:"user"`
	State        string  `json:"state"`
	CPUPercent   float64 `json:"cpu_percent"`
	RSSBytes     uint64  `json:"rss_bytes"`
	Threads      int     `json:"threads"`
	Unit         string  `json:"unit"`
	Name         string  `json:"name"`
	Cmdline      string  `json:"cmdline"`
	IOReadBytes  uint64  `json:"io_read_bytes"`
	IOWriteBytes uint64  `json:"io_write_bytes"`
	IOReadBps    float64 `json:"io_read_bps"`
	IOWriteBps   float64 `json:"io_write_bps"`
	OpenFDs      int     `json:"open_fds"`
}

type procIOCounters struct {
	readBytes  uint64
	writeBytes uint64
}

type ProcessCollector struct {
	mu           sync.Mutex
	prevProcCPU  map[int]uint64
	prevProcIO   map[int]procIOCounters
	prevSysTotal uint64
	prevSampleAt time.Time
	uidCache     map[uint32]string
}

func NewProcessCollector() *ProcessCollector {
	return &ProcessCollector{
		prevProcCPU: make(map[int]uint64),
		prevProcIO:  make(map[int]procIOCounters),
		uidCache:    make(map[uint32]string),
	}
}

func (pc *ProcessCollector) lookupUser(uid uint32) string {
	if name, ok := pc.uidCache[uid]; ok {
		return name
	}
	if len(pc.uidCache) >= maxUIDCacheEntries {
		pc.uidCache = make(map[uint32]string)
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		name := strconv.FormatUint(uint64(uid), 10)
		pc.uidCache[uid] = name
		return name
	}
	pc.uidCache[uid] = u.Username
	return u.Username
}

func readFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (pc *ProcessCollector) List() ([]ProcessInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	sysCPU := readCPU().total
	pageSize := uint64(os.Getpagesize())
	now := time.Now().UTC()

	pc.mu.Lock()
	defer pc.mu.Unlock()

	dSys := float64(0)
	if pc.prevSysTotal > 0 && sysCPU > pc.prevSysTotal {
		dSys = float64(sysCPU - pc.prevSysTotal)
	}
	var dt float64
	if !pc.prevSampleAt.IsZero() {
		dt = now.Sub(pc.prevSampleAt).Seconds()
	}
	newProcCPU := make(map[int]uint64, len(entries))
	newProcIO := make(map[int]procIOCounters, len(entries))
	out := make([]ProcessInfo, 0, len(entries))

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		info, procTicks, hasIO, ok := pc.readOneProcess(pid, pageSize)
		if !ok {
			continue
		}
		newProcCPU[pid] = procTicks
		if prevTicks, exists := pc.prevProcCPU[pid]; exists && dSys > 0 && procTicks >= prevTicks {
			info.CPUPercent = float64(procTicks-prevTicks) / dSys * 100.0
		}
		if hasIO {
			curIO := procIOCounters{readBytes: info.IOReadBytes, writeBytes: info.IOWriteBytes}
			newProcIO[pid] = curIO
			if prevIO, exists := pc.prevProcIO[pid]; exists && dt > 0 {
				if curIO.readBytes >= prevIO.readBytes {
					info.IOReadBps = float64(curIO.readBytes-prevIO.readBytes) / dt
				}
				if curIO.writeBytes >= prevIO.writeBytes {
					info.IOWriteBps = float64(curIO.writeBytes-prevIO.writeBytes) / dt
				}
			}
		}
		out = append(out, info)
	}

	pc.prevProcCPU = newProcCPU
	pc.prevProcIO = newProcIO
	pc.prevSysTotal = sysCPU
	pc.prevSampleAt = now

	sort.Slice(out, func(i, j int) bool {
		if out[i].CPUPercent != out[j].CPUPercent {
			return out[i].CPUPercent > out[j].CPUPercent
		}
		return out[i].RSSBytes > out[j].RSSBytes
	})
	return out, nil
}

func (pc *ProcessCollector) readOneProcess(pid int, pageSize uint64) (ProcessInfo, uint64, bool, bool) {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	statRaw, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return ProcessInfo{}, 0, false, false
	}
	statStr := string(statRaw)
	lparen := strings.IndexByte(statStr, '(')
	rparen := strings.LastIndexByte(statStr, ')')
	if lparen < 0 || rparen <= lparen {
		return ProcessInfo{}, 0, false, false
	}
	name := statStr[lparen+1 : rparen]
	rest := strings.Fields(statStr[rparen+1:])
	if len(rest) < 22 {
		return ProcessInfo{}, 0, false, false
	}
	state := rest[0]
	ppid, _ := strconv.Atoi(rest[1])
	utime, _ := strconv.ParseUint(rest[11], 10, 64)
	stime, _ := strconv.ParseUint(rest[12], 10, 64)
	threads, _ := strconv.Atoi(rest[17])
	rssPages, _ := strconv.ParseUint(rest[21], 10, 64)

	var username string
	if fi, err := os.Stat(base); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			username = pc.lookupUser(st.Uid)
		}
	}

	cmdlineBytes, _ := readFileLimited(filepath.Join(base, "cmdline"), maxCmdlineBytes)
	cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdlineBytes), "\x00", " "))

	unit := extractSystemdUnit(filepath.Join(base, "cgroup"))

	var ioRead, ioWrite uint64
	var hasIO bool
	if ioRaw, ioErr := os.ReadFile(filepath.Join(base, "io")); ioErr == nil {
		ioRead, ioWrite, hasIO = ParseProcIO(string(ioRaw))
	}
	openFDs := 0
	if fds, fdErr := os.ReadDir(filepath.Join(base, "fd")); fdErr == nil {
		openFDs = len(fds)
	}

	return ProcessInfo{
		PID:          pid,
		PPID:         ppid,
		User:         username,
		State:        state,
		RSSBytes:     rssPages * pageSize,
		Threads:      threads,
		Unit:         unit,
		Name:         name,
		Cmdline:      cmdline,
		IOReadBytes:  ioRead,
		IOWriteBytes: ioWrite,
		OpenFDs:      openFDs,
	}, utime + stime, hasIO, true
}

func ParseProcIO(content string) (readBytes, writeBytes uint64, ok bool) {
	st, ok := ParseProcIOFull(content)
	if !ok {
		return 0, 0, false
	}
	return st.ReadBytes, st.WriteBytes, true
}

func extractSystemdUnit(cgroupPath string) string {
	data, err := os.ReadFile(cgroupPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		segs := strings.Split(parts[2], "/")
		for i := len(segs) - 1; i >= 0; i-- {
			seg := segs[i]
			if strings.HasSuffix(seg, ".service") || strings.HasSuffix(seg, ".scope") {
				return seg
			}
		}
	}
	return ""
}

func SendSignal(pid int, sigName string) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to signal protected PID %d", pid)
	}
	if pid == os.Getpid() {
		return fmt.Errorf("refusing to signal agent self PID %d", pid)
	}
	var sig syscall.Signal
	switch strings.ToUpper(sigName) {
	case "SIGTERM":
		sig = syscall.SIGTERM
	case "SIGKILL":
		sig = syscall.SIGKILL
	case "SIGHUP":
		sig = syscall.SIGHUP
	case "SIGINT":
		sig = syscall.SIGINT
	case "SIGUSR1":
		sig = syscall.SIGUSR1
	case "SIGUSR2":
		sig = syscall.SIGUSR2
	default:
		return fmt.Errorf("unsupported signal %q", sigName)
	}
	if err := syscall.Kill(pid, sig); err != nil {
		return fmt.Errorf("kill(%d, %s): %w", pid, sigName, err)
	}
	return nil
}
