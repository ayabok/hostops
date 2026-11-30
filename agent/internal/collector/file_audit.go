package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hostops-agent/internal/config"
)

const (
	inotifyReadBufSize      = 32 * 1024
	dockerTargetSyncPeriod  = 30 * time.Second
	writeDebounceDuration   = 1 * time.Second
	maxDebounceMapEntries   = 4096
	defaultFileEventsLimit  = 200
	maxFileEventsLimit      = 1000
	fileAuditSubChanBuffer  = 128
)

type FileAuditEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Scope         string    `json:"scope"` // host | docker
	Op            string    `json:"op"`    // create | write | read | delete | attrib
	Path          string    `json:"path"`
	HostPath      string    `json:"host_path,omitempty"`
	IsDir         bool      `json:"is_dir,omitempty"`
	ContainerID   string    `json:"container_id,omitempty"`
	ContainerName string    `json:"container_name,omitempty"`
}

type FileAuditQuery struct {
	Scope       string
	ContainerID string
	Op          string
	Query       string
	Limit       int
}

type FileAuditStatus struct {
	Enabled         bool     `json:"enabled"`
	WatchDocker     bool     `json:"watch_docker"`
	ActiveWatches   int      `json:"active_watches"`
	MaxWatches      int      `json:"max_watches"`
	WatchPaths      []string `json:"watch_paths"`
	BufferedEvents  int      `json:"buffered_events"`
	DroppedEvents   uint64   `json:"dropped_events"`
	TotalRecorded   uint64   `json:"total_recorded"`
	DockerTargets   int      `json:"docker_targets"`
	WatchTruncated  bool     `json:"watch_truncated"`
	LastError       string   `json:"last_error,omitempty"`
}

type FileAuditTelemetrySummary struct {
	Enabled        bool   `json:"enabled"`
	ActiveWatches  int    `json:"active_watches"`
	BufferedEvents int    `json:"buffered_events"`
	TotalRecorded  uint64 `json:"total_recorded"`
}

type watchMeta struct {
	hostDir       string
	scope         string
	containerID   string
	containerName string
	hostPrefix    string
	contPrefix    string
}

type FileAuditSubscriber struct {
	id    uint64
	query FileAuditQuery
	ch    chan FileAuditEvent
}

type FileAuditWatcher struct {
	mu      sync.RWMutex
	cfg     config.FileAuditConfig
	docker  *DockerCollector
	enabled bool

	inotifyFD   int
	inotifyFile *os.File
	wdToMeta    map[int]*watchMeta
	pathToWD    map[string]int
	truncated   bool
	lastError   string
	dockerCount int

	ring          []FileAuditEvent
	ringCap       int
	ringHead      int
	ringCount     int
	totalRecorded atomic.Uint64
	droppedEvents atomic.Uint64

	debounce map[string]time.Time

	subMu      sync.Mutex
	nextSubID  uint64
	subs       map[uint64]*FileAuditSubscriber
	stopOnce   sync.Once
	internalCh chan struct{}
	resyncCh   chan struct{}
}

func NewFileAuditWatcher(cfg config.FileAuditConfig, docker *DockerCollector) *FileAuditWatcher {
	maxEvents := cfg.MaxEvents
	if maxEvents <= 0 {
		maxEvents = config.DefaultFileAuditMaxEvents
	}
	return &FileAuditWatcher{
		cfg:        cloneFileAuditConfig(cfg),
		docker:     docker,
		enabled:    cfg.EffectiveEnabled(),
		inotifyFD:  -1,
		wdToMeta:   make(map[int]*watchMeta),
		pathToWD:   make(map[string]int),
		ring:       make([]FileAuditEvent, maxEvents),
		ringCap:    maxEvents,
		debounce:   make(map[string]time.Time),
		subs:       make(map[uint64]*FileAuditSubscriber),
		internalCh: make(chan struct{}),
		resyncCh:   make(chan struct{}, 1),
	}
}

func cloneFileAuditConfig(cfg config.FileAuditConfig) config.FileAuditConfig {
	cp := cfg
	if cfg.Enabled != nil {
		v := *cfg.Enabled
		cp.Enabled = &v
	}
	if cfg.WatchDocker != nil {
		v := *cfg.WatchDocker
		cp.WatchDocker = &v
	}
	if cfg.WatchPaths != nil {
		cp.WatchPaths = append([]string(nil), cfg.WatchPaths...)
	}
	if cfg.ExcludePaths != nil {
		cp.ExcludePaths = append([]string(nil), cfg.ExcludePaths...)
	}
	if cfg.Events != nil {
		cp.Events = append([]string(nil), cfg.Events...)
	}
	if cp.MaxWatches <= 0 {
		cp.MaxWatches = config.DefaultFileAuditMaxWatches
	}
	if cp.MaxEvents <= 0 {
		cp.MaxEvents = config.DefaultFileAuditMaxEvents
	}
	if cp.ReadDebounceSec <= 0 {
		cp.ReadDebounceSec = config.DefaultFileAuditReadDebounceSec
	}
	if len(cp.Events) == 0 {
		cp.Events = []string{"create", "write", "read", "delete", "attrib"}
	}
	return cp
}

func (w *FileAuditWatcher) UpdateConfig(cfg config.FileAuditConfig) {
	norm := cloneFileAuditConfig(cfg)
	w.mu.Lock()
	w.cfg = norm
	w.enabled = norm.EffectiveEnabled()
	if norm.MaxEvents != w.ringCap && norm.MaxEvents > 0 {
		newRing := make([]FileAuditEvent, norm.MaxEvents)
		existing := w.snapshotRingLocked()
		if len(existing) > norm.MaxEvents {
			existing = existing[len(existing)-norm.MaxEvents:]
		}
		copy(newRing, existing)
		w.ring = newRing
		w.ringCap = norm.MaxEvents
		w.ringHead = len(existing) % norm.MaxEvents
		w.ringCount = len(existing)
	}
	w.mu.Unlock()

	select {
	case w.resyncCh <- struct{}{}:
	default:
	}
}

func (w *FileAuditWatcher) Stop() {
	w.stopOnce.Do(func() {
		close(w.internalCh)
		w.closeInotify()
	})
}

func (w *FileAuditWatcher) closeInotify() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inotifyFile != nil {
		_ = w.inotifyFile.Close()
		w.inotifyFile = nil
		w.inotifyFD = -1
	} else if w.inotifyFD >= 0 {
		_ = syscall.Close(w.inotifyFD)
		w.inotifyFD = -1
	}
	w.wdToMeta = make(map[int]*watchMeta)
	w.pathToWD = make(map[string]int)
}

func (w *FileAuditWatcher) Run(stopCh <-chan struct{}) {
	defer w.Stop()

	if err := w.initInotify(); err != nil {
		w.mu.Lock()
		w.lastError = err.Error()
		w.mu.Unlock()
		return
	}

	w.syncAllTargets(context.Background())

	// Close inotify fd promptly on external stop signal to unblock reader.
	go func() {
		select {
		case <-stopCh:
			w.Stop()
		case <-w.internalCh:
		}
	}()

	syncStop := make(chan struct{})
	defer close(syncStop)
	go func() {
		ticker := time.NewTicker(dockerTargetSyncPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-w.internalCh:
				return
			case <-syncStop:
				return
			case <-w.resyncCh:
				w.syncAllTargets(context.Background())
			case <-ticker.C:
				w.syncAllTargets(context.Background())
			}
		}
	}()

	buf := make([]byte, inotifyReadBufSize)
	for {
		w.mu.RLock()
		f := w.inotifyFile
		w.mu.RUnlock()
		if f == nil {
			return
		}
		n, err := f.Read(buf)
		if n > 0 {
			w.processRawInotifyBytes(buf[:n])
		}
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			var pathErr *os.PathError
			if errors.As(err, &pathErr) && (errors.Is(pathErr.Err, syscall.EBADF) || errors.Is(pathErr.Err, os.ErrClosed)) {
				return
			}
			select {
			case <-stopCh:
				return
			case <-w.internalCh:
				return
			default:
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func (w *FileAuditWatcher) initInotify() error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("inotify_init1: %w", err)
	}
	f := os.NewFile(uintptr(fd), "inotify")
	if f == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("failed to wrap inotify fd")
	}
	w.mu.Lock()
	w.inotifyFD = fd
	w.inotifyFile = f
	w.lastError = ""
	w.mu.Unlock()
	return nil
}

func (w *FileAuditWatcher) computeMaskLocked() uint32 {
	if !w.enabled {
		return 0
	}
	var mask uint32
	for _, ev := range w.cfg.Events {
		switch ev {
		case "create":
			mask |= syscall.IN_CREATE | syscall.IN_MOVED_TO
		case "write":
			mask |= syscall.IN_CLOSE_WRITE | syscall.IN_MODIFY
		case "read":
			mask |= syscall.IN_OPEN | syscall.IN_ACCESS
		case "delete":
			mask |= syscall.IN_DELETE | syscall.IN_MOVED_FROM | syscall.IN_DELETE_SELF
		case "attrib":
			mask |= syscall.IN_ATTRIB
		}
	}
	if mask != 0 {
		mask |= syscall.IN_EXCL_UNLINK
	}
	return mask
}

func (w *FileAuditWatcher) syncAllTargets(ctx context.Context) {
	w.mu.RLock()
	enabled := w.enabled
	watchDocker := w.cfg.EffectiveWatchDocker()
	watchPaths := append([]string(nil), w.cfg.WatchPaths...)
	excludePaths := append([]string(nil), w.cfg.ExcludePaths...)
	maxWatches := w.cfg.MaxWatches
	fd := w.inotifyFD
	mask := w.computeMaskLocked()
	w.mu.RUnlock()

	if fd < 0 {
		return
	}
	if !enabled || mask == 0 {
		w.clearAllWatches()
		return
	}

	desired := make(map[string]*watchMeta)
	for _, root := range watchPaths {
		cleaned := filepath.Clean(root)
		if isSystemExcludedDir(cleaned) || isExcludedPath(cleaned, excludePaths) {
			continue
		}
		walkDirTree(cleaned, excludePaths, maxWatches-len(desired), func(dir string) {
			desired[dir] = &watchMeta{
				hostDir:    dir,
				scope:      "host",
				hostPrefix: "",
				contPrefix: "",
			}
		})
		if len(desired) >= maxWatches {
			break
		}
	}

	dockerTargetCount := 0
	if watchDocker && w.docker != nil && len(desired) < maxWatches {
		targets := w.docker.ListWatchTargets(ctx)
		dockerTargetCount = len(targets)
		for _, tgt := range targets {
			for _, bm := range tgt.BindMounts {
				if isSystemExcludedDir(bm.Source) || isExcludedPath(bm.Source, excludePaths) {
					continue
				}
				walkDirTree(bm.Source, excludePaths, maxWatches-len(desired), func(dir string) {
					desired[dir] = &watchMeta{
						hostDir:       dir,
						scope:         "docker",
						containerID:   tgt.ShortID,
						containerName: tgt.Name,
						hostPrefix:    bm.Source,
						contPrefix:    bm.Destination,
					}
				})
				if len(desired) >= maxWatches {
					break
				}
			}
			layerDir := tgt.UpperDir
			if layerDir == "" {
				layerDir = tgt.MergedDir
			}
			if layerDir != "" && len(desired) < maxWatches {
				cleanLayer := filepath.Clean(layerDir)
				walkDirTree(cleanLayer, excludePaths, maxWatches-len(desired), func(dir string) {
					if _, exists := desired[dir]; exists {
						return
					}
					desired[dir] = &watchMeta{
						hostDir:       dir,
						scope:         "docker",
						containerID:   tgt.ShortID,
						containerName: tgt.Name,
						hostPrefix:    cleanLayer,
						contPrefix:    "/",
					}
				})
			}
			if len(desired) >= maxWatches {
				break
			}
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	w.dockerCount = dockerTargetCount
	w.truncated = len(desired) >= maxWatches
	if w.inotifyFD < 0 {
		return
	}

	// Remove watches no longer desired
	for path, wd := range w.pathToWD {
		if _, ok := desired[path]; !ok {
			_, _ = syscall.InotifyRmWatch(w.inotifyFD, uint32(wd))
			delete(w.pathToWD, path)
			delete(w.wdToMeta, wd)
		}
	}

	// Add or update watches
	for path, meta := range desired {
		if existingWD, exists := w.pathToWD[path]; exists {
			w.wdToMeta[existingWD] = meta
			continue
		}
		if len(w.wdToMeta) >= maxWatches {
			w.truncated = true
			break
		}
		wd, err := syscall.InotifyAddWatch(w.inotifyFD, path, mask)
		if err != nil {
			continue
		}
		w.pathToWD[path] = wd
		w.wdToMeta[wd] = meta
	}
}

func (w *FileAuditWatcher) clearAllWatches() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inotifyFD >= 0 {
		for _, wd := range w.pathToWD {
			_, _ = syscall.InotifyRmWatch(w.inotifyFD, uint32(wd))
		}
	}
	w.pathToWD = make(map[string]int)
	w.wdToMeta = make(map[int]*watchMeta)
	w.truncated = false
	w.dockerCount = 0
}

func (w *FileAuditWatcher) processRawInotifyBytes(raw []byte) {
	const headerSize = 16
	offset := 0
	for offset+headerSize <= len(raw) {
		wd := int(int32(binary.LittleEndian.Uint32(raw[offset : offset+4])))
		mask := binary.LittleEndian.Uint32(raw[offset+4 : offset+8])
		nameLen := int(binary.LittleEndian.Uint32(raw[offset+12 : offset+16]))
		offset += headerSize

		var name string
		if nameLen > 0 {
			end := offset + nameLen
			if end > len(raw) {
				break
			}
			nameBytes := raw[offset:end]
			name = strings.TrimRight(string(nameBytes), "\x00")
			offset = end
		}

		w.handleInotifyEvent(wd, mask, name)
	}
}

func (w *FileAuditWatcher) handleInotifyEvent(wd int, mask uint32, name string) {
	if mask&syscall.IN_Q_OVERFLOW != 0 {
		w.droppedEvents.Add(1)
		return
	}
	if mask&syscall.IN_IGNORED != 0 {
		w.mu.Lock()
		if meta, ok := w.wdToMeta[wd]; ok {
			delete(w.pathToWD, meta.hostDir)
			delete(w.wdToMeta, wd)
		}
		w.mu.Unlock()
		return
	}

	w.mu.RLock()
	meta := w.wdToMeta[wd]
	cfg := w.cfg
	enabled := w.enabled
	inotifyFD := w.inotifyFD
	watchMask := w.computeMaskLocked()
	w.mu.RUnlock()

	if !enabled || meta == nil {
		return
	}

	isDir := mask&syscall.IN_ISDIR != 0
	hostPath := meta.hostDir
	if name != "" {
		hostPath = filepath.Join(meta.hostDir, name)
	}

	if isExcludedPath(hostPath, cfg.ExcludePaths) {
		return
	}

	op := mapInotifyMaskToOp(mask, isDir)
	if op == "" || !eventEnabled(cfg.Events, op) {
		return
	}

	// Auto-watch newly created subdirectories within watch limit
	if isDir && op == "create" && name != "" && inotifyFD >= 0 && watchMask != 0 {
		w.tryAutoWatchSubdir(hostPath, meta, cfg.ExcludePaths, cfg.MaxWatches, watchMask)
	}

	now := time.Now().UTC()
	if w.shouldDebounce(op, hostPath, now, cfg.ReadDebounceSec) {
		return
	}

	displayPath := hostPath
	outHostPath := ""
	if meta.scope == "docker" && meta.hostPrefix != "" && meta.contPrefix != "" {
		rel, err := filepath.Rel(meta.hostPrefix, hostPath)
		if err == nil && !strings.HasPrefix(rel, "..") {
			if rel == "." {
				displayPath = meta.contPrefix
			} else {
				displayPath = filepath.Join(meta.contPrefix, rel)
			}
			outHostPath = hostPath
		}
	}

	ev := FileAuditEvent{
		Timestamp:     now,
		Scope:         meta.scope,
		Op:            op,
		Path:          displayPath,
		HostPath:      outHostPath,
		IsDir:         isDir,
		ContainerID:   meta.containerID,
		ContainerName: meta.containerName,
	}

	w.appendEvent(ev)
	w.broadcastEvent(ev)
}

func (w *FileAuditWatcher) tryAutoWatchSubdir(dir string, parent *watchMeta, excludes []string, maxWatches int, mask uint32) {
	if isSystemExcludedDir(dir) || isExcludedPath(dir, excludes) {
		return
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inotifyFD < 0 {
		return
	}
	if _, exists := w.pathToWD[dir]; exists {
		return
	}
	if len(w.wdToMeta) >= maxWatches {
		w.truncated = true
		return
	}
	wd, err := syscall.InotifyAddWatch(w.inotifyFD, dir, mask)
	if err != nil {
		return
	}
	w.pathToWD[dir] = wd
	w.wdToMeta[wd] = &watchMeta{
		hostDir:       dir,
		scope:         parent.scope,
		containerID:   parent.containerID,
		containerName: parent.containerName,
		hostPrefix:    parent.hostPrefix,
		contPrefix:    parent.contPrefix,
	}
}

func (w *FileAuditWatcher) shouldDebounce(op, hostPath string, now time.Time, readDebounceSec int) bool {
	var window time.Duration
	switch op {
	case "read":
		window = time.Duration(readDebounceSec) * time.Second
	case "write":
		window = writeDebounceDuration
	default:
		return false
	}
	if window <= 0 {
		return false
	}

	key := op + "|" + hostPath
	w.mu.Lock()
	defer w.mu.Unlock()

	if prev, ok := w.debounce[key]; ok && now.Sub(prev) < window {
		return true
	}
	if len(w.debounce) >= maxDebounceMapEntries {
		cutoff := now.Add(-time.Duration(maxInt(readDebounceSec, 5)) * time.Second)
		for k, ts := range w.debounce {
			if ts.Before(cutoff) {
				delete(w.debounce, k)
			}
		}
		if len(w.debounce) >= maxDebounceMapEntries {
			w.debounce = make(map[string]time.Time)
		}
	}
	w.debounce[key] = now
	return false
}

func (w *FileAuditWatcher) appendEvent(ev FileAuditEvent) {
	w.mu.Lock()
	if w.ringCap > 0 {
		w.ring[w.ringHead] = ev
		w.ringHead = (w.ringHead + 1) % w.ringCap
		if w.ringCount < w.ringCap {
			w.ringCount++
		}
	}
	w.mu.Unlock()
	w.totalRecorded.Add(1)
}

func (w *FileAuditWatcher) snapshotRingLocked() []FileAuditEvent {
	if w.ringCount == 0 || w.ringCap == 0 {
		return nil
	}
	out := make([]FileAuditEvent, 0, w.ringCount)
	start := 0
	if w.ringCount == w.ringCap {
		start = w.ringHead
	}
	for i := 0; i < w.ringCount; i++ {
		idx := (start + i) % w.ringCap
		out = append(out, w.ring[idx])
	}
	return out
}

func (w *FileAuditWatcher) Query(q FileAuditQuery) []FileAuditEvent {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultFileEventsLimit
	} else if limit > maxFileEventsLimit {
		limit = maxFileEventsLimit
	}

	w.mu.RLock()
	all := w.snapshotRingLocked()
	w.mu.RUnlock()

	matched := make([]FileAuditEvent, 0, minInt(len(all), limit))
	for _, ev := range all {
		if MatchesFileAuditQuery(ev, q) {
			matched = append(matched, ev)
		}
	}
	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched
}

func (w *FileAuditWatcher) Status() FileAuditStatus {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return FileAuditStatus{
		Enabled:        w.enabled,
		WatchDocker:    w.cfg.EffectiveWatchDocker(),
		ActiveWatches:  len(w.wdToMeta),
		MaxWatches:     w.cfg.MaxWatches,
		WatchPaths:     append([]string(nil), w.cfg.WatchPaths...),
		BufferedEvents: w.ringCount,
		DroppedEvents:  w.droppedEvents.Load(),
		TotalRecorded:  w.totalRecorded.Load(),
		DockerTargets:  w.dockerCount,
		WatchTruncated: w.truncated,
		LastError:      w.lastError,
	}
}

func (w *FileAuditWatcher) Summary() *FileAuditTelemetrySummary {
	if w == nil {
		return nil
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return &FileAuditTelemetrySummary{
		Enabled:        w.enabled,
		ActiveWatches:  len(w.wdToMeta),
		BufferedEvents: w.ringCount,
		TotalRecorded:  w.totalRecorded.Load(),
	}
}

func (w *FileAuditWatcher) Subscribe(q FileAuditQuery) *FileAuditSubscriber {
	w.subMu.Lock()
	defer w.subMu.Unlock()
	w.nextSubID++
	sub := &FileAuditSubscriber{
		id:    w.nextSubID,
		query: q,
		ch:    make(chan FileAuditEvent, fileAuditSubChanBuffer),
	}
	w.subs[sub.id] = sub
	return sub
}

func (w *FileAuditWatcher) Unsubscribe(sub *FileAuditSubscriber) {
	if sub == nil {
		return
	}
	w.subMu.Lock()
	delete(w.subs, sub.id)
	w.subMu.Unlock()
}

func (sub *FileAuditSubscriber) C() <-chan FileAuditEvent {
	return sub.ch
}

func (w *FileAuditWatcher) broadcastEvent(ev FileAuditEvent) {
	w.subMu.Lock()
	defer w.subMu.Unlock()
	for _, sub := range w.subs {
		if !MatchesFileAuditQuery(ev, sub.query) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			w.droppedEvents.Add(1)
		}
	}
}

func MatchesFileAuditQuery(ev FileAuditEvent, q FileAuditQuery) bool {
	scope := strings.ToLower(strings.TrimSpace(q.Scope))
	if scope != "" && scope != "all" && ev.Scope != scope {
		return false
	}
	op := strings.ToLower(strings.TrimSpace(q.Op))
	if op != "" && op != "all" && ev.Op != op {
		return false
	}
	cid := strings.TrimSpace(q.ContainerID)
	if cid != "" {
		if ev.ContainerID == "" && ev.ContainerName == "" {
			return false
		}
		if !strings.HasPrefix(ev.ContainerID, cid) && !strings.EqualFold(ev.ContainerName, cid) {
			return false
		}
	}
	kw := strings.ToLower(strings.TrimSpace(q.Query))
	if kw != "" {
		if !strings.Contains(strings.ToLower(ev.Path), kw) &&
			!strings.Contains(strings.ToLower(ev.HostPath), kw) &&
			!strings.Contains(strings.ToLower(ev.ContainerName), kw) &&
			!strings.Contains(strings.ToLower(ev.ContainerID), kw) &&
			!strings.Contains(strings.ToLower(ev.Op), kw) {
			return false
		}
	}
	return true
}

func mapInotifyMaskToOp(mask uint32, isDir bool) string {
	switch {
	case mask&(syscall.IN_DELETE|syscall.IN_MOVED_FROM|syscall.IN_DELETE_SELF) != 0:
		return "delete"
	case mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
		return "create"
	case mask&(syscall.IN_CLOSE_WRITE|syscall.IN_MODIFY) != 0:
		return "write"
	case mask&syscall.IN_ATTRIB != 0:
		return "attrib"
	case mask&(syscall.IN_OPEN|syscall.IN_ACCESS) != 0:
		// Directory open/access happens constantly during normal walks/stats; keep file reads only.
		if isDir {
			return ""
		}
		return "read"
	default:
		return ""
	}
}

func eventEnabled(allowed []string, op string) bool {
	for _, a := range allowed {
		if a == op {
			return true
		}
	}
	return false
}

func isSystemExcludedDir(dir string) bool {
	c := filepath.Clean(dir)
	if c == "/" {
		return true
	}
	for _, prefix := range []string{"/proc", "/sys", "/dev", "/run"} {
		if c == prefix || strings.HasPrefix(c, prefix+"/") {
			return true
		}
	}
	return false
}

func isExcludedPath(path string, excludes []string) bool {
	base := filepath.Base(path)
	for _, pat := range excludes {
		p := strings.TrimSpace(pat)
		if p == "" {
			continue
		}
		if ok, _ := filepath.Match(p, base); ok {
			return true
		}
		if ok, _ := filepath.Match(p, path); ok {
			return true
		}
		if strings.Contains(path, "/"+strings.Trim(p, "/")+"/") || strings.HasSuffix(path, "/"+strings.Trim(p, "/")) {
			return true
		}
	}
	return false
}

func walkDirTree(root string, excludes []string, budget int, fn func(dir string)) {
	if budget <= 0 {
		return
	}
	fi, err := os.Lstat(root)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return
	}
	count := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fs.SkipDir
		}
		if isSystemExcludedDir(p) || isExcludedPath(p, excludes) {
			return fs.SkipDir
		}
		if count >= budget {
			return fs.SkipAll
		}
		fn(p)
		count++
		return nil
	})
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
