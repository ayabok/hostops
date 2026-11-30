package shm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const (
	DefaultDir                 = "/dev/shm/hostops-agent"
	DefaultMaxBytes            = int64(32 * 1024 * 1024)
	DefaultSpillThresholdBytes = int64(64 * 1024)
	minFreeSpaceBytes          = int64(2 * 1024 * 1024)
)

var ErrQuotaExceeded = errors.New("shm store quota exceeded")

// Store manages temporary spill files and offloaded caches under /dev/shm (with temp fallback).
type Store struct {
	dir        string
	maxBytes   int64
	isFallback bool

	mu      sync.Mutex
	tracked map[string]int64
	closed  bool
}

// NewStore creates and prepares a secure working directory for /dev/shm offloading.
func NewStore(preferredDir string, maxBytes int64) (*Store, error) {
	dir := strings.TrimSpace(preferredDir)
	if dir == "" {
		dir = DefaultDir
	}
	dir = filepath.Clean(dir)
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	euid := os.Geteuid()
	candidates := []struct {
		path     string
		fallback bool
	}{
		{path: dir, fallback: false},
		{path: fmt.Sprintf("%s-%d", dir, euid), fallback: false},
		{path: filepath.Join(os.TempDir(), fmt.Sprintf("hostops-agent-%d", euid)), fallback: true},
	}

	var lastErr error
	for _, cand := range candidates {
		if err := prepareSecureDir(cand.path); err != nil {
			lastErr = err
			continue
		}
		if cand.fallback {
			log.Printf("Warning: shm directory %q unavailable (%v); falling back to %s", dir, lastErr, cand.path)
		}
		return &Store{
			dir:        cand.path,
			maxBytes:   maxBytes,
			isFallback: cand.fallback,
			tracked:    make(map[string]int64),
		}, nil
	}
	return nil, fmt.Errorf("prepare shm store: %w", lastErr)
}

func prepareSecureDir(path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("path %q exists and is not a real directory", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	} else {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
	}

	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("path %q is not a real directory", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("path %q is owned by uid %d (expected %d)", path, st.Uid, os.Geteuid())
		}
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}

	probe, err := os.CreateTemp(path, ".probe-*")
	if err != nil {
		return err
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)

	var sfs syscall.Statfs_t
	if err := syscall.Statfs(path, &sfs); err != nil {
		return err
	}
	freeBytes := uint64(sfs.Bavail) * uint64(sfs.Bsize)
	if freeBytes < uint64(minFreeSpaceBytes) {
		return fmt.Errorf("insufficient free space on %s (%d bytes available)", path, freeBytes)
	}
	return nil
}

func (s *Store) Dir() string {
	return s.dir
}

func (s *Store) IsFallback() bool {
	return s.isFallback
}

func (s *Store) MaxBytes() int64 {
	return s.maxBytes
}

func (s *Store) UsedBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	for _, n := range s.tracked {
		total += n
	}
	return total
}

func (s *Store) usedExcludingLocked(excludePath string) int64 {
	var total int64
	for p, n := range s.tracked {
		if p == excludePath {
			continue
		}
		total += n
	}
	return total
}

func (s *Store) tryAddBytes(path string, delta int64, excludePath string) error {
	if delta < 0 {
		return fmt.Errorf("negative byte delta %d", delta)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("shm store is closed")
	}
	cur := s.tracked[path]
	other := s.usedExcludingLocked(excludePath)
	if path != excludePath {
		other -= cur
	}
	if other+cur+delta > s.maxBytes {
		return ErrQuotaExceeded
	}
	s.tracked[path] = cur + delta
	return nil
}

func (s *Store) rollbackBytes(path string, delta int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.tracked[path]
	if cur <= delta {
		delete(s.tracked, path)
	} else {
		s.tracked[path] = cur - delta
	}
}

func (s *Store) releasePath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tracked, path)
}

func isStaleTempName(name string) bool {
	if strings.HasPrefix(name, "spill-") && strings.HasSuffix(name, ".tmp") {
		return true
	}
	if strings.Contains(name, ".tmp-") {
		return true
	}
	if strings.HasPrefix(name, ".probe-") {
		return true
	}
	return false
}

// CleanupStale removes orphaned temporary files from previous runs while preserving active tracked files.
func (s *Store) CleanupStale() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	active := make(map[string]struct{}, len(s.tracked))
	for p := range s.tracked {
		active[p] = struct{}{}
	}
	s.mu.Unlock()

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !isStaleTempName(name) {
			continue
		}
		full := filepath.Join(s.dir, name)
		if _, ok := active[full]; ok {
			continue
		}
		_ = os.Remove(full)
	}
	return nil
}

func validatePlainFileName(name string) error {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("invalid shm file name %q", name)
	}
	return nil
}

type quotaFileWriter struct {
	store      *Store
	f          *os.File
	tmpPath    string
	targetPath string
	written    int64
}

func (qw *quotaFileWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := qw.store.tryAddBytes(qw.tmpPath, int64(len(p)), qw.targetPath); err != nil {
		return 0, err
	}
	n, err := qw.f.Write(p)
	if n > 0 {
		qw.written += int64(n)
	}
	if n < len(p) {
		qw.store.rollbackBytes(qw.tmpPath, int64(len(p)-n))
	}
	return n, err
}

// WriteFileAtomic streams data via writeFn into a temp file under Store and renames it atomically.
func (s *Store) WriteFileAtomic(name string, writeFn func(io.Writer) error) (string, error) {
	if err := validatePlainFileName(name); err != nil {
		return "", err
	}
	if writeFn == nil {
		return "", fmt.Errorf("writeFn must not be nil")
	}

	targetPath := filepath.Join(s.dir, name)
	tmpFile, err := os.CreateTemp(s.dir, "."+name+".tmp-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			s.releasePath(tmpPath)
		}
	}()

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return "", err
	}

	qw := &quotaFileWriter{
		store:      s,
		f:          tmpFile,
		tmpPath:    tmpPath,
		targetPath: targetPath,
	}
	if err := writeFn(qw); err != nil {
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", errors.New("shm store is closed")
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		s.mu.Unlock()
		return "", err
	}
	delete(s.tracked, tmpPath)
	s.tracked[targetPath] = qw.written
	s.mu.Unlock()

	cleanup = false
	return targetPath, nil
}

// Open opens a named file inside the Store directory read-only without following symlinks.
func (s *Store) Open(name string) (*os.File, error) {
	if err := validatePlainFileName(name); err != nil {
		return nil, err
	}
	target := filepath.Join(s.dir, name)
	fd, err := syscall.Open(target, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), target), nil
}

// Remove deletes a named file from the Store directory and releases its quota accounting.
func (s *Store) Remove(name string) error {
	if err := validatePlainFileName(name); err != nil {
		return err
	}
	target := filepath.Join(s.dir, name)
	err := os.Remove(target)
	s.releasePath(target)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Close removes all files tracked by this Store.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	paths := make([]string, 0, len(s.tracked))
	for p := range s.tracked {
		paths = append(paths, p)
	}
	s.tracked = make(map[string]int64)
	s.mu.Unlock()

	var firstErr error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// SpillBuffer keeps small payloads in memory and transparently spills larger payloads to Store (/dev/shm).
type SpillBuffer struct {
	store     *Store
	threshold int64

	mu       sync.Mutex
	mem      *bytes.Buffer
	file     *os.File
	filePath string
	size     int64
	closed   bool
}

// NewSpillBuffer creates a SpillBuffer backed by Store once writes exceed thresholdBytes.
func (s *Store) NewSpillBuffer(thresholdBytes int64) *SpillBuffer {
	if thresholdBytes <= 0 {
		thresholdBytes = DefaultSpillThresholdBytes
	}
	return &SpillBuffer{
		store:     s,
		threshold: thresholdBytes,
	}
}

// NewMemoryOnlySpillBuffer creates a SpillBuffer without a backing store (falls back to memory).
func NewMemoryOnlySpillBuffer(thresholdBytes int64) *SpillBuffer {
	if thresholdBytes <= 0 {
		thresholdBytes = DefaultSpillThresholdBytes
	}
	return &SpillBuffer{
		threshold: thresholdBytes,
	}
}

func (b *SpillBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return 0, errors.New("spill buffer is closed")
	}
	if len(p) == 0 {
		return 0, nil
	}

	if b.file != nil {
		if err := b.store.tryAddBytes(b.filePath, int64(len(p)), ""); err != nil {
			return 0, err
		}
		n, err := b.file.Write(p)
		if n > 0 {
			b.size += int64(n)
		}
		if n < len(p) {
			b.store.rollbackBytes(b.filePath, int64(len(p)-n))
		}
		return n, err
	}

	if b.store == nil || b.size+int64(len(p)) <= b.threshold {
		if b.mem == nil {
			b.mem = &bytes.Buffer{}
		}
		n, err := b.mem.Write(p)
		b.size += int64(n)
		return n, err
	}

	// Spill current memory contents + incoming slice into /dev/shm.
	var existing []byte
	if b.mem != nil {
		existing = b.mem.Bytes()
	}
	totalNew := int64(len(existing)) + int64(len(p))

	f, err := os.CreateTemp(b.store.dir, "spill-*.tmp")
	if err != nil {
		return 0, err
	}
	fpath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(fpath)
			b.store.releasePath(fpath)
		}
	}()

	if err := os.Chmod(fpath, 0o600); err != nil {
		return 0, err
	}
	if err := b.store.tryAddBytes(fpath, totalNew, ""); err != nil {
		return 0, err
	}
	if len(existing) > 0 {
		if _, err := f.Write(existing); err != nil {
			return 0, err
		}
	}
	if _, err := f.Write(p); err != nil {
		return 0, err
	}

	cleanup = false
	b.file = f
	b.filePath = fpath
	b.mem = nil // Release Go heap buffer immediately.
	b.size = totalNew
	return len(p), nil
}

func (b *SpillBuffer) Spilled() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.file != nil
}

func (b *SpillBuffer) Len() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.size
}

func (b *SpillBuffer) FilePath() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.filePath
}

// OpenReader returns a reader over the buffered payload without copying large spilled files back into heap.
func (b *SpillBuffer) OpenReader() (io.ReadCloser, int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil, 0, errors.New("spill buffer is closed")
	}
	if b.file != nil {
		return io.NopCloser(io.NewSectionReader(b.file, 0, b.size)), b.size, nil
	}
	if b.mem != nil {
		return io.NopCloser(bytes.NewReader(b.mem.Bytes())), b.size, nil
	}
	return io.NopCloser(bytes.NewReader(nil)), 0, nil
}

// Close frees memory and removes any spilled temporary file from /dev/shm.
func (b *SpillBuffer) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mem = nil
	f := b.file
	fpath := b.filePath
	store := b.store
	b.file = nil
	b.filePath = ""
	b.mu.Unlock()

	var firstErr error
	if f != nil {
		if err := f.Close(); err != nil {
			firstErr = err
		}
		if err := os.Remove(fpath); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
		if store != nil {
			store.releasePath(fpath)
		}
	}
	return firstErr
}
