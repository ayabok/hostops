package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"hostops-agent/internal/collector"
	"hostops-agent/internal/config"
	"hostops-agent/internal/console"
	"hostops-agent/internal/sbom"
	"hostops-agent/internal/scanner"
	"hostops-agent/internal/shm"
)

const (
	maxProcessSignalBodyBytes = 4096
	maxLogTailSessions        = 8
	maxLogTailWSReadBytes     = 4096
	maxAgentBinaryBytes       = 64 * 1024 * 1024
)

type AgentServer struct {
	cfg            *config.Config
	cfgPath        string
	cfgMu          sync.RWMutex
	agentVersion   string
	binarySHA256   string
	execPath       string
	telemetry      *collector.TelemetrySampler
	processes      *collector.ProcessCollector
	docker         *collector.DockerCollector
	storage        *collector.StorageCollector
	fileAudit       *collector.FileAuditWatcher
	trafficMonitor  *collector.TrafficMonitor
	proxmox         *collector.ProxmoxCollector
	ceph            *collector.CephCollector
	hardwareStorage *collector.HardwareStorageCollector
	osUpdates       *collector.OsUpdateManager
	sbomMgr         *sbom.Manager
	shmStore       *shm.Store
	consoleH       *console.Handler
	activeLogTails atomic.Int32
	updating       atomic.Bool
	shutdownCh     chan struct{}
	shutdownOnce   sync.Once
	shutdownDelay  time.Duration
	execPathFn     func() (string, error)
	verifyBinFn    func(context.Context, string) (string, error)
}

func NewAgentServer(cfg *config.Config, version string, tel *collector.TelemetrySampler) *AgentServer {
	return NewAgentServerWithStore(cfg, version, tel, nil)
}

func NewAgentServerWithStore(cfg *config.Config, version string, tel *collector.TelemetrySampler, store *shm.Store) *AgentServer {
	execPath, binSHA := detectRunningBinary()
	srv := &AgentServer{
		cfg:           cfg,
		cfgPath:       config.DefaultConfigPath,
		agentVersion:  version,
		binarySHA256:  binSHA,
		execPath:      execPath,
		telemetry:     tel,
		processes:     collector.NewProcessCollector(),
		docker:        collector.NewDockerCollector(""),
		storage:       collector.NewStorageCollector(),
		proxmox:         collector.NewProxmoxCollector(),
		ceph:            collector.NewCephCollector(),
		hardwareStorage: collector.NewHardwareStorageCollector(),
		osUpdates:       collector.NewOsUpdateManager(),
		sbomMgr:         sbom.NewManagerWithStore(store),
		shmStore:      store,
		consoleH:      console.NewHandler(&cfg.Console),
		shutdownCh:    make(chan struct{}),
		shutdownDelay: 200 * time.Millisecond,
	}
	srv.wireSBOMDocker()
	return srv
}

func (s *AgentServer) wireSBOMDocker() {
	if s.sbomMgr == nil {
		return
	}
	if s.docker == nil {
		s.sbomMgr.SetDockerTargetProvider(nil)
		return
	}
	dc := s.docker
	s.sbomMgr.SetDockerTargetProvider(func(ctx context.Context, maxContainers int) []sbom.DockerTarget {
		raw := dc.ListSBOMTargets(ctx, maxContainers)
		if len(raw) == 0 {
			return nil
		}
		out := make([]sbom.DockerTarget, 0, len(raw))
		for _, item := range raw {
			out = append(out, sbom.DockerTarget{
				ID:         item.ID,
				ShortID:    item.ShortID,
				Name:       item.Name,
				Image:      item.Image,
				PID:        item.PID,
				Running:    item.Running,
				MergedDir:  item.MergedDir,
				WorkingDir: item.WorkingDir,
			})
		}
		return out
	})
}

func (s *AgentServer) SetDockerCollector(d *collector.DockerCollector) {
	s.docker = d
	s.wireSBOMDocker()
}

func (s *AgentServer) SetStorageCollector(st *collector.StorageCollector) {
	s.storage = st
}

func (s *AgentServer) SetFileAuditWatcher(fa *collector.FileAuditWatcher) {
	s.fileAudit = fa
}

func (s *AgentServer) SetTrafficMonitor(tm *collector.TrafficMonitor) {
	s.trafficMonitor = tm
}

func (s *AgentServer) SetProxmoxCollector(p *collector.ProxmoxCollector) {
	s.proxmox = p
}

func (s *AgentServer) SetCephCollector(c *collector.CephCollector) {
	s.ceph = c
}

func (s *AgentServer) SetHardwareStorageCollector(hw *collector.HardwareStorageCollector) {
	s.hardwareStorage = hw
}

func (s *AgentServer) SHMStore() *shm.Store {
	return s.shmStore
}

// Config returns the current validated agent configuration snapshot pointer.
func (s *AgentServer) Config() *config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func (s *AgentServer) SpillThresholdBytes() int64 {
	cfg := s.Config()
	if cfg == nil {
		return shm.DefaultSpillThresholdBytes
	}
	kb := cfg.Memory.ShmSpillThresholdKB
	if kb <= 0 {
		return shm.DefaultSpillThresholdBytes
	}
	return int64(kb) * 1024
}

func (s *AgentServer) SetConfigPath(path string) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		s.cfgPath = config.DefaultConfigPath
	} else {
		s.cfgPath = trimmed
	}
}

func (s *AgentServer) ShutdownCh() <-chan struct{} {
	return s.shutdownCh
}

func (s *AgentServer) requestShutdown() {
	s.shutdownOnce.Do(func() {
		if s.shutdownCh != nil {
			close(s.shutdownCh)
		}
	})
}

func (s *AgentServer) ConsoleHandler() *console.Handler {
	return s.consoleH
}

func (s *AgentServer) InternalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/info", s.handleInfo)
	mux.HandleFunc("/api/v1/agent/update", s.handleAgentUpdate)
	mux.HandleFunc("/api/v1/agent/config", s.handleAgentConfig)
	mux.HandleFunc("/api/v1/telemetry", s.handleTelemetry)
	mux.HandleFunc("/api/v1/sbom", s.handleSBOM)
	mux.HandleFunc("/api/v1/processes", s.handleProcesses)
	mux.HandleFunc("/api/v1/processes/", s.handleProcessSignal)
	mux.HandleFunc("/api/v1/network", s.handleNetwork)
	mux.HandleFunc("/api/v1/docker", s.handleDocker)
	mux.HandleFunc("/api/v1/docker/containers/", s.handleDockerContainerDetail)
	mux.HandleFunc("/api/v1/storage", s.handleStorage)
	mux.HandleFunc("/api/v1/proxmox", s.handleProxmox)
	mux.HandleFunc("/api/v1/proxmox/guests/", s.handleProxmoxGuestDetail)
	mux.HandleFunc("/api/v1/ceph", s.handleCeph)
	mux.HandleFunc("/api/v1/hardware-storage", s.handleHardwareStorage)
	mux.HandleFunc("/api/v1/file-events", s.handleFileEvents)
	mux.HandleFunc("/api/v1/file-events/tail", s.handleFileEventsTail)
	mux.HandleFunc("/api/v1/traffic-monitor/status", s.handleTrafficStatus)
	mux.HandleFunc("/api/v1/traffic-monitor/rules", s.handleTrafficRules)
	mux.HandleFunc("/api/v1/traffic-monitor/events", s.handleTrafficEvents)
	mux.HandleFunc("/api/v1/traffic-monitor/tail", s.handleTrafficTail)
	mux.HandleFunc("/api/v1/logs/search", s.handleLogsSearch)
	mux.HandleFunc("/api/v1/logs/tail", s.handleLogsTail)
	mux.HandleFunc("/api/v1/asm/scan", s.handleAsmScan)
	mux.HandleFunc("/api/v1/os-updates", s.handleOsUpdatesCheck)
	mux.HandleFunc("/api/v1/os-updates/check", s.handleOsUpdatesCheck)
	mux.HandleFunc("/api/v1/os-updates/apply", s.handleOsUpdatesApply)
	mux.HandleFunc("/api/v1/os-updates/jobs/", s.handleOsUpdatesJob)
	mux.HandleFunc("/api/v1/os-updates/reboot", s.handleOsUpdatesReboot)
	mux.HandleFunc("/api/v1/console", s.consoleH.ServeWS)
	mux.HandleFunc("/api/v1/console/sessions", s.consoleH.ServeSessionsHTTP)
	mux.HandleFunc("/api/v1/console/sessions/", s.consoleH.ServeSessionDetailHTTP)
	mux.HandleFunc("/api/v1/docker/console", s.consoleH.ServeDockerWS)
	mux.HandleFunc("/api/v1/proxmox/console", s.consoleH.ServeProxmoxWS)
	return mux
}

func (s *AgentServer) Handler() http.Handler {
	return s.authAndIPMiddleware(s.InternalHandler())
}

func (s *AgentServer) authAndIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.Config()
		if cfg == nil || len(cfg.AllowedNets) == 0 {
			http.Error(w, "forbidden IP", http.StatusForbidden)
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		allowed := false
		if ip != nil {
			for _, ipNet := range cfg.AllowedNets {
				if ipNet.Contains(ip) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			http.Error(w, "forbidden IP", http.StatusForbidden)
			return
		}

		authHdr := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authHdr, prefix) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := strings.TrimPrefix(authHdr, prefix)
		if subtle.ConstantTimeCompare([]byte(got), []byte(cfg.APIToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *AgentServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.Config()
	hostname, _ := os.Hostname()
	midBytes, _ := os.ReadFile("/etc/machine-id")
	osRel := sbom.ReadOSRelease()
	kernelBytes, _ := os.ReadFile("/proc/sys/kernel/osrelease")

	writeJSON(w, http.StatusOK, map[string]any{
		"hostname":        hostname,
		"machine_id":      strings.TrimSpace(string(midBytes)),
		"os_name":         osRel.Name,
		"os_version":      osRel.VersionID,
		"kernel":          strings.TrimSpace(string(kernelBytes)),
		"arch":            runtime.GOARCH,
		"agent_version":   s.agentVersion,
		"binary_sha256":   s.binarySHA256,
		"console_enabled": cfg != nil && cfg.Console.Enabled,
	})
}

func (s *AgentServer) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.telemetry.Latest())
}

func (s *AgentServer) handleAsmScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req scanner.ScanRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json: " + err.Error()})
		return
	}
	if _, err := scanner.ValidateRequest(req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	resp, err := scanner.Scan(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *AgentServer) handleSBOM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.Config()
	refresh := r.URL.Query().Get("refresh") != "false"
	w.Header().Set("Content-Type", "application/json")
	var sbomCfg *config.SBOMConfig
	if cfg != nil {
		sbomCfg = &cfg.SBOM
	}
	if err := s.sbomMgr.WriteJSONContext(r.Context(), w, sbomCfg, s.agentVersion, refresh); err != nil {
		log.Printf("SBOM stream error: %v", err)
	}
}

func (s *AgentServer) handleProcesses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	procs, err := s.processes.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"processes": procs})
}

func (s *AgentServer) handleProcessSignal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/processes/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[1] != "signal" {
		http.NotFound(w, r)
		return
	}
	pid, err := strconv.Atoi(parts[0])
	if err != nil || pid <= 0 {
		http.Error(w, "invalid pid", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxProcessSignalBodyBytes)
	var body struct {
		Signal string `json:"signal"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := collector.SendSignal(pid, body.Signal); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pid": pid, "signal": body.Signal, "status": "sent"})
}

func (s *AgentServer) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, collector.CollectNetwork())
}

func (s *AgentServer) handleDocker(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.docker == nil {
		writeJSON(w, http.StatusOK, collector.DockerSnapshot{
			Available:   false,
			Reason:      "docker collector not configured",
			CollectedAt: time.Now().UTC(),
			Containers:  []collector.DockerContainerInfo{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.docker.Collect(r.Context()))
}

func (s *AgentServer) handleDockerContainerDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cid := strings.TrimPrefix(r.URL.Path, "/api/v1/docker/containers/")
	cid = strings.TrimSuffix(cid, "/")
	if cid == "" || strings.Contains(cid, "/") || !collector.ValidateContainerID(cid) {
		http.Error(w, "invalid container id", http.StatusBadRequest)
		return
	}
	if s.docker == nil {
		http.Error(w, "docker collector not configured", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	includeLogs := strings.EqualFold(q.Get("logs"), "true") || q.Get("logs") == "1"
	tail, _ := strconv.Atoi(q.Get("tail"))
	detail, status, err := s.docker.InspectContainer(r.Context(), cid, includeLogs, tail)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *AgentServer) handleStorage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.storage == nil {
		writeJSON(w, http.StatusOK, collector.StorageSnapshot{
			CollectedAt: time.Now().UTC(),
			Filesystems: []collector.FilesystemInfo{},
			Devices:     []collector.DiskDeviceIO{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.storage.Collect())
}

func (s *AgentServer) handleProxmox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.proxmox == nil {
		writeJSON(w, http.StatusOK, collector.ProxmoxSnapshot{
			Available:   false,
			Reason:      "proxmox collector not configured",
			CollectedAt: time.Now().UTC(),
			Guests:      []collector.ProxmoxGuestInfo{},
			Storages:    []collector.ProxmoxStorageInfo{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.proxmox.Collect(r.Context()))
}

func (s *AgentServer) handleProxmoxGuestDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/proxmox/guests/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		http.Error(w, "invalid proxmox guest path", http.StatusBadRequest)
		return
	}
	guestType := strings.ToLower(strings.TrimSpace(parts[0]))
	if guestType != "qemu" && guestType != "lxc" {
		http.Error(w, "invalid guest type (must be qemu or lxc)", http.StatusBadRequest)
		return
	}
	vmid, err := strconv.Atoi(parts[1])
	if err != nil || vmid < 1 || vmid > 999999999 {
		http.Error(w, "invalid vmid", http.StatusBadRequest)
		return
	}
	if s.proxmox == nil {
		http.Error(w, "proxmox collector not configured", http.StatusServiceUnavailable)
		return
	}
	detail, status, err := s.proxmox.InspectGuest(r.Context(), guestType, vmid)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *AgentServer) handleCeph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.ceph == nil {
		writeJSON(w, http.StatusOK, collector.CephSnapshot{
			Available:   false,
			Reason:      "ceph collector not configured",
			CollectedAt: time.Now().UTC(),
			OSDs:        []collector.CephOSDInfo{},
			Pools:       []collector.CephPoolInfo{},
			Monitors:    []collector.CephMonitorInfo{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.ceph.Collect(r.Context()))
}

func (s *AgentServer) handleHardwareStorage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.hardwareStorage == nil {
		writeJSON(w, http.StatusOK, collector.HardwareStorageSnapshot{
			Available:   false,
			Reason:      "hardware storage collector not configured",
			CollectedAt: time.Now().UTC(),
			Health:      "UNKNOWN",
			RAID:        collector.RAIDSection{Controllers: []collector.RAIDController{}},
			SMART:       collector.SMARTSection{Disks: []collector.SMARTDiskInfo{}},
		})
		return
	}
	refresh := r.URL.Query().Get("refresh") == "true" || r.URL.Query().Get("refresh") == "1"
	writeJSON(w, http.StatusOK, s.hardwareStorage.Collect(r.Context(), refresh))
}

func parseFileAuditQuery(q url.Values) collector.FileAuditQuery {
	limit, _ := strconv.Atoi(q.Get("limit"))
	return collector.FileAuditQuery{
		Scope:       q.Get("scope"),
		ContainerID: q.Get("container_id"),
		Op:          q.Get("op"),
		Query:       q.Get("query"),
		Limit:       limit,
	}
}

func (s *AgentServer) handleFileEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.fileAudit == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"events": []collector.FileAuditEvent{},
			"status": collector.FileAuditStatus{Enabled: false, WatchPaths: []string{}},
		})
		return
	}
	query := parseFileAuditQuery(r.URL.Query())
	events := s.fileAudit.Query(query)
	if events == nil {
		events = []collector.FileAuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"status": s.fileAudit.Status(),
	})
}

func (s *AgentServer) handleFileEventsTail(w http.ResponseWriter, r *http.Request) {
	release, status, err := s.AcquireLogTail()
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	defer release()

	conn, err := logUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxLogTailWSReadBytes)
	s.RunFileEventsTailConn(r.Context(), conn, r.URL.Query())
}

func (s *AgentServer) RunFileEventsTailConn(parentCtx context.Context, conn console.WSConn, q url.Values) {
	defer conn.Close()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	go func() {
		defer cancel()
		for {
			if _, _, rerr := conn.ReadMessage(); rerr != nil {
				return
			}
		}
	}()

	var writeMu sync.Mutex
	writeJSONWS := func(v any) error {
		payload, err := json.Marshal(v)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(websocket.TextMessage, payload)
	}

	if s.fileAudit == nil {
		_ = writeJSONWS(map[string]string{"error": "file audit watcher is not active"})
		return
	}

	query := parseFileAuditQuery(q)
	sub := s.fileAudit.Subscribe(query)
	defer s.fileAudit.Unsubscribe(sub)

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub.C():
			if err := writeJSONWS(ev); err != nil {
				return
			}
		}
	}
}

const maxTrafficRulesBodyBytes = 256 * 1024

func (s *AgentServer) handleTrafficStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.trafficMonitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": collector.TrafficStatus{Enabled: false, Available: false},
			"rules":  []collector.TrafficRule{},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": s.trafficMonitor.Status(),
		"rules":  s.trafficMonitor.Rules(),
	})
}

func (s *AgentServer) handleTrafficRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.trafficMonitor == nil {
		http.Error(w, "traffic monitor not configured", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTrafficRulesBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	var payload struct {
		Rules []collector.TrafficRule `json:"rules"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	for _, rule := range payload.Rules {
		if _, err := collector.ValidateAndNormalizeTrafficRule(rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	st, err := s.trafficMonitor.SyncRules(r.Context(), payload.Rules)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"detail": err.Error(),
			"status": st,
			"rules":  s.trafficMonitor.Rules(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": st,
		"rules":  s.trafficMonitor.Rules(),
	})
}

func (s *AgentServer) handleTrafficEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.trafficMonitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"events": []collector.TrafficEvent{},
			"status": collector.TrafficStatus{Enabled: false, Available: false},
		})
		return
	}
	q := r.URL.Query()
	sinceSeq, _ := strconv.ParseUint(q.Get("since_seq"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	events, st := s.trafficMonitor.EventsSince(sinceSeq, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"status": st,
	})
}

func (s *AgentServer) handleTrafficTail(w http.ResponseWriter, r *http.Request) {
	release, status, err := s.AcquireLogTail()
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	defer release()

	conn, err := logUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxLogTailWSReadBytes)
	s.RunTrafficTailConn(r.Context(), conn, r.URL.Query())
}

func (s *AgentServer) RunTrafficTailConn(parentCtx context.Context, conn console.WSConn, q url.Values) {
	defer conn.Close()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	go func() {
		defer cancel()
		for {
			if _, _, rerr := conn.ReadMessage(); rerr != nil {
				return
			}
		}
	}()

	var writeMu sync.Mutex
	writeJSONWS := func(v any) error {
		payload, err := json.Marshal(v)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(websocket.TextMessage, payload)
	}

	if s.trafficMonitor == nil {
		_ = writeJSONWS(map[string]string{"error": "traffic monitor is not active"})
		return
	}

	sub := s.trafficMonitor.Subscribe(collector.TrafficQuery{
		RuleID: q.Get("rule_id"),
		Chain:  q.Get("chain"),
		Proto:  q.Get("proto"),
	})
	defer s.trafficMonitor.Unsubscribe(sub)

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub.C():
			if err := writeJSONWS(ev); err != nil {
				return
			}
		}
	}
}

func (s *AgentServer) handleLogsSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.Config()
	var logsCfg *config.LogsConfig
	if cfg != nil {
		logsCfg = &cfg.Logs
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	entries, err := collector.SearchLogs(r.Context(), logsCfg, collector.LogQuery{
		Source:   q.Get("source"),
		Unit:     q.Get("unit"),
		Priority: q.Get("priority"),
		Query:    q.Get("query"),
		Since:    q.Get("since"),
		Until:    q.Get("until"),
		Path:     q.Get("path"),
		Limit:    limit,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func checkLogWSOrigin(r *http.Request) bool {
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

var logUpgrader = websocket.Upgrader{
	CheckOrigin: checkLogWSOrigin,
}

func (s *AgentServer) AcquireLogTail() (func(), int, error) {
	if int(s.activeLogTails.Add(1)) > maxLogTailSessions {
		s.activeLogTails.Add(-1)
		return nil, http.StatusTooManyRequests, fmt.Errorf("max log tail sessions reached")
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.activeLogTails.Add(-1)
		})
	}
	return release, 0, nil
}

func (s *AgentServer) handleLogsTail(w http.ResponseWriter, r *http.Request) {
	release, status, err := s.AcquireLogTail()
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	defer release()

	conn, err := logUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxLogTailWSReadBytes)
	s.RunLogsTailConn(r.Context(), conn, r.URL.Query())
}

func (s *AgentServer) RunLogsTailConn(parentCtx context.Context, conn console.WSConn, q url.Values) {
	defer conn.Close()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	// Detect client disconnect promptly so TailLogs / journalctl -f stops immediately.
	go func() {
		defer cancel()
		for {
			if _, _, rerr := conn.ReadMessage(); rerr != nil {
				return
			}
		}
	}()

	var writeMu sync.Mutex
	writeJSONWS := func(v any) error {
		payload, err := json.Marshal(v)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteMessage(websocket.TextMessage, payload)
	}

	cfg := s.Config()
	var logsCfg *config.LogsConfig
	if cfg != nil {
		logsCfg = &cfg.Logs
	}
	err := collector.TailLogs(ctx, logsCfg, collector.LogQuery{
		Source:   q.Get("source"),
		Unit:     q.Get("unit"),
		Priority: q.Get("priority"),
		Path:     q.Get("path"),
	}, func(entry collector.LogEntry) error {
		return writeJSONWS(entry)
	})
	if err != nil && ctx.Err() == nil {
		_ = writeJSONWS(map[string]string{"error": err.Error()})
	}
}

func EnsureTLSConfig(cfg *config.TLSConfig) (*tls.Config, string, error) {
	if !cfg.Enabled {
		return nil, "", nil
	}
	certPath := cfg.CertFile
	keyPath := cfg.KeyFile
	if _, err := os.Stat(certPath); os.IsNotExist(err) && cfg.AutoSelfSigned {
		if err := generateSelfSignedCert(certPath, keyPath); err != nil {
			return nil, "", err
		}
		log.Printf("Generated self-signed TLS certificate at %s", certPath)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load tls keypair: %w", err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	fp := hex.EncodeToString(sum[:])

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if caPath := strings.TrimSpace(cfg.ClientCAFile); caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, "", fmt.Errorf("read client_ca_file %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, "", fmt.Errorf("parse client_ca_file %q: no valid certificates found", caPath)
		}
		tlsCfg.ClientCAs = pool
		if cfg.RequireClientCert {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if cfg.RequireClientCert {
		return nil, "", fmt.Errorf("tls.client_ca_file must be configured when tls.require_client_cert is true")
	}
	return tlsCfg, fp, nil
}

func generateSelfSignedCert(certPath, keyPath string) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	hostname, _ := os.Hostname()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostname, Organization: []string{"HostOps Agent"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{hostname, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return err
	}
	return pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
}

func (s *AgentServer) SetOsUpdateManager(m *collector.OsUpdateManager) {
	s.osUpdates = m
}

func (s *AgentServer) handleOsUpdatesCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.Config()
	if cfg != nil && !cfg.OsUpdates.EffectiveEnabled() {
		http.Error(w, "os updates check is disabled on this agent", http.StatusForbidden)
		return
	}
	if s.osUpdates == nil {
		http.Error(w, "os updates manager not initialized", http.StatusInternalServerError)
		return
	}
	refresh := false
	rawRefresh := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("refresh")))
	if rawRefresh == "1" || rawRefresh == "true" || rawRefresh == "yes" {
		refresh = true
	} else if r.Method == http.MethodPost && rawRefresh == "" {
		refresh = true
	}
	if !refresh && r.Method == http.MethodGet {
		if cached := s.osUpdates.LastCheck(); cached != nil {
			writeJSON(w, http.StatusOK, cached)
			return
		}
	}
	timeoutSec := config.DefaultOsUpdatesCheckTimeoutSec
	if cfg != nil {
		timeoutSec = cfg.OsUpdates.EffectiveCheckTimeoutSec()
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	res, err := s.osUpdates.Check(ctx, refresh)
	if err != nil {
		if errors.Is(err, collector.ErrOsUpdateBusy) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if res != nil {
			writeJSON(w, http.StatusBadGateway, res)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *AgentServer) handleOsUpdatesApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.Config()
	if cfg != nil && (!cfg.OsUpdates.EffectiveEnabled() || !cfg.OsUpdates.EffectiveAllowApply()) {
		http.Error(w, "os update apply is disabled on this agent", http.StatusForbidden)
		return
	}
	if s.osUpdates == nil {
		http.Error(w, "os updates manager not initialized", http.StatusInternalServerError)
		return
	}
	var req collector.OsUpdateApplyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}
	timeoutSec := config.DefaultOsUpdatesApplyTimeoutSec
	if cfg != nil {
		timeoutSec = cfg.OsUpdates.EffectiveApplyTimeoutSec()
	}
	job, err := s.osUpdates.StartApply(req, time.Duration(timeoutSec)*time.Second)
	if err != nil {
		switch {
		case errors.Is(err, collector.ErrOsUpdateBusy):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, collector.ErrOsUpdateInvalidMode), errors.Is(err, collector.ErrOsUpdateInvalidPkg):
			http.Error(w, err.Error(), http.StatusBadRequest)
		case errors.Is(err, collector.ErrOsUpdateUnsupportedPM):
			http.Error(w, err.Error(), http.StatusNotImplemented)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *AgentServer) handleOsUpdatesJob(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.osUpdates == nil {
		http.Error(w, "os updates manager not initialized", http.StatusInternalServerError)
		return
	}
	jobID := strings.TrimPrefix(r.URL.Path, "/api/v1/os-updates/jobs/")
	jobID = strings.TrimSpace(strings.Trim(jobID, "/"))
	if jobID == "" {
		http.Error(w, "job_id is required", http.StatusBadRequest)
		return
	}
	job, ok := s.osUpdates.GetJob(jobID)
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *AgentServer) handleOsUpdatesReboot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.Config()
	if cfg != nil && (!cfg.OsUpdates.EffectiveEnabled() || !cfg.OsUpdates.EffectiveAllowReboot()) {
		http.Error(w, "os reboot is disabled on this agent", http.StatusForbidden)
		return
	}
	if s.osUpdates == nil {
		http.Error(w, "os updates manager not initialized", http.StatusInternalServerError)
		return
	}
	var req collector.OsRebootRequest
	if r.Body != nil {
		dec := json.NewDecoder(io.LimitReader(r.Body, 8*1024))
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	delaySec, method, err := s.osUpdates.ScheduleReboot(ctx, req.DelaySec, req.Reason)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"scheduled": true,
		"delay_sec": delaySec,
		"method":    method,
	})
}
