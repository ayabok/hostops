package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"hostops-agent/internal/config"
)

const maxAgentConfigBodyBytes = 64 * 1024

type AgentConfigPatch struct {
	ProxyURL                  *string   `json:"proxy_url"`
	ServerURL                 *string   `json:"server_url"`
	ServerTLSVerify           *bool     `json:"server_tls_verify"`
	ReconnectInitialSec       *int      `json:"reconnect_initial_sec"`
	ReconnectMaxSec           *int      `json:"reconnect_max_sec"`
	AllowedIPs                *[]string `json:"allowed_ips"`
	ConsoleEnabled            *bool     `json:"console_enabled"`
	ConsoleUser               *string   `json:"console_user"`
	ConsoleAllowedUsers       *[]string `json:"console_allowed_users"`
	ConsoleShell              *string   `json:"console_shell"`
	ConsoleIdleTimeoutMinutes     *int      `json:"console_idle_timeout_minutes"`
	ConsoleDetachedTimeoutMinutes *int      `json:"console_detached_timeout_minutes"`
	ConsoleBufferKB               *int      `json:"console_buffer_kb"`
	ConsoleMaxSessions            *int      `json:"console_max_sessions"`
	SBOMScanPaths             *[]string `json:"sbom_scan_paths"`
	SBOMMaxDepth              *int      `json:"sbom_max_depth"`
	SBOMIncludeDocker         *bool     `json:"sbom_include_docker"`
	SBOMDockerScanPaths       *[]string `json:"sbom_docker_scan_paths"`
	SBOMDockerMaxContainers   *int      `json:"sbom_docker_max_containers"`
	LogsEnableJournald        *bool     `json:"logs_enable_journald"`
	LogsAllowedPaths          *[]string `json:"logs_allowed_paths"`
	FileAuditEnabled          *bool     `json:"file_audit_enabled"`
	FileAuditWatchPaths       *[]string `json:"file_audit_watch_paths"`
	FileAuditExcludePaths     *[]string `json:"file_audit_exclude_paths"`
	FileAuditEvents           *[]string `json:"file_audit_events"`
	FileAuditWatchDocker      *bool     `json:"file_audit_watch_docker"`
	Restart                   *bool     `json:"restart"`
}

func nonNilStrings(entries []string) []string {
	if entries == nil {
		return []string{}
	}
	return append([]string(nil), entries...)
}

func (s *AgentServer) currentConfigPath() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if strings.TrimSpace(s.cfgPath) == "" {
		return config.DefaultConfigPath
	}
	return s.cfgPath
}

func (s *AgentServer) loadLiveConfigSnapshot() (*config.Config, string) {
	cfgPath := s.currentConfigPath()
	if cfgPath != "" {
		if diskCfg, err := config.Load(cfgPath); err == nil {
			return diskCfg, cfgPath
		}
	}
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg.Clone(), cfgPath
}

func (s *AgentServer) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGetAgentConfig(w, r)
	case http.MethodPost:
		s.handlePostAgentConfig(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AgentServer) handleGetAgentConfig(w http.ResponseWriter, _ *http.Request) {
	cfg, cfgPath := s.loadLiveConfigSnapshot()
	if cfg == nil {
		http.Error(w, "config not loaded", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"config_path":           cfgPath,
		"mode":                  cfg.Mode,
		"server_url":            cfg.ServerURL,
		"host_id":               cfg.HostID,
		"proxy_url":             config.MaskProxyURL(cfg.ProxyURL),
		"proxy_configured":      cfg.ProxyURL != "",
		"server_tls_verify":     cfg.EffectiveServerTLSVerify(),
		"reconnect_initial_sec": cfg.ReconnectInitialSec,
		"reconnect_max_sec":     cfg.ReconnectMaxSec,
		"listen":                cfg.Listen,
		"allowed_ips":           nonNilStrings(cfg.AllowedIPs),
		"tls": map[string]any{
			"enabled":             cfg.TLS.Enabled,
			"auto_self_signed":    cfg.TLS.AutoSelfSigned,
			"cert_file":           cfg.TLS.CertFile,
			"key_file":            cfg.TLS.KeyFile,
			"client_ca_file":      cfg.TLS.ClientCAFile,
			"require_client_cert": cfg.TLS.RequireClientCert,
		},
		"sbom": map[string]any{
			"scan_paths":            nonNilStrings(cfg.SBOM.ScanPaths),
			"max_depth":             cfg.SBOM.MaxDepth,
			"include_docker":        cfg.SBOM.EffectiveIncludeDocker(),
			"docker_scan_paths":     nonNilStrings(cfg.SBOM.DockerScanPaths),
			"docker_max_containers": cfg.SBOM.DockerMaxContainers,
		},
		"logs": map[string]any{
			"enable_journald": cfg.Logs.EnableJournald,
			"allowed_paths":   nonNilStrings(cfg.Logs.AllowedPaths),
		},
		"file_audit": map[string]any{
			"enabled":           cfg.FileAudit.EffectiveEnabled(),
			"watch_paths":       nonNilStrings(cfg.FileAudit.WatchPaths),
			"exclude_paths":     nonNilStrings(cfg.FileAudit.ExcludePaths),
			"events":            nonNilStrings(cfg.FileAudit.Events),
			"watch_docker":      cfg.FileAudit.EffectiveWatchDocker(),
			"max_watches":       cfg.FileAudit.MaxWatches,
			"max_events":        cfg.FileAudit.MaxEvents,
			"read_debounce_sec": cfg.FileAudit.ReadDebounceSec,
		},
		"console": map[string]any{
			"enabled":                  cfg.Console.Enabled,
			"shell":                    cfg.Console.Shell,
			"user":                     cfg.Console.User,
			"allowed_users":            nonNilStrings(cfg.Console.AllowedUsers),
			"idle_timeout_minutes":     cfg.Console.IdleTimeoutMinutes,
			"detached_timeout_minutes": cfg.Console.DetachedTimeoutMinutes,
			"buffer_kb":                cfg.Console.BufferKB,
			"max_sessions":             cfg.Console.MaxSessions,
		},
		"memory": map[string]any{
			"go_mem_limit_mb":        cfg.Memory.GoMemLimitMB,
			"gogc":                   cfg.Memory.GOGC,
			"oom_score_adj":          cfg.Memory.EffectiveOOMScoreAdjust(),
			"shm_dir":                cfg.Memory.ShmDir,
			"shm_spill_threshold_kb": cfg.Memory.ShmSpillThresholdKB,
			"shm_max_mb":             cfg.Memory.ShmMaxMB,
		},
		"watchdog": map[string]any{
			"enabled":                  cfg.Watchdog.EffectiveEnabled(),
			"check_interval_sec":       cfg.Watchdog.CheckIntervalSec,
			"stall_timeout_sec":        cfg.Watchdog.StallTimeoutSec,
			"max_disconnected_minutes": cfg.Watchdog.EffectiveMaxDisconnectedMinutes(),
		},
	})
}

func validatePatchBounds(patch *AgentConfigPatch) error {
	if patch.SBOMMaxDepth != nil && (*patch.SBOMMaxDepth < 1 || *patch.SBOMMaxDepth > 32) {
		return fmt.Errorf("sbom_max_depth must be between 1 and 32")
	}
	if patch.SBOMDockerMaxContainers != nil && (*patch.SBOMDockerMaxContainers < 1 || *patch.SBOMDockerMaxContainers > 128) {
		return fmt.Errorf("sbom_docker_max_containers must be between 1 and 128")
	}
	if patch.ConsoleIdleTimeoutMinutes != nil && (*patch.ConsoleIdleTimeoutMinutes < 1 || *patch.ConsoleIdleTimeoutMinutes > 1440) {
		return fmt.Errorf("console_idle_timeout_minutes must be between 1 and 1440")
	}
	if patch.ConsoleDetachedTimeoutMinutes != nil && (*patch.ConsoleDetachedTimeoutMinutes < 0 || *patch.ConsoleDetachedTimeoutMinutes > 43200) {
		return fmt.Errorf("console_detached_timeout_minutes must be between 0 and 43200")
	}
	if patch.ConsoleBufferKB != nil && (*patch.ConsoleBufferKB < config.MinConsoleBufferKB || *patch.ConsoleBufferKB > config.MaxConsoleBufferKB) {
		return fmt.Errorf("console_buffer_kb must be between %d and %d", config.MinConsoleBufferKB, config.MaxConsoleBufferKB)
	}
	if patch.ConsoleMaxSessions != nil && (*patch.ConsoleMaxSessions < 1 || *patch.ConsoleMaxSessions > 64) {
		return fmt.Errorf("console_max_sessions must be between 1 and 64")
	}
	if patch.ReconnectInitialSec != nil && (*patch.ReconnectInitialSec < 1 || *patch.ReconnectInitialSec > 3600) {
		return fmt.Errorf("reconnect_initial_sec must be between 1 and 3600")
	}
	if patch.ReconnectMaxSec != nil && (*patch.ReconnectMaxSec < 1 || *patch.ReconnectMaxSec > 3600) {
		return fmt.Errorf("reconnect_max_sec must be between 1 and 3600")
	}
	if patch.ConsoleShell != nil && strings.TrimSpace(*patch.ConsoleShell) == "" {
		return fmt.Errorf("console_shell must not be empty")
	}
	return nil
}

func applyConfigPatch(nextCfg *config.Config, patch *AgentConfigPatch) ([]string, error) {
	changed := make([]string, 0, 12)
	if patch.ProxyURL != nil {
		nextCfg.ProxyURL = *patch.ProxyURL
		changed = append(changed, "proxy_url")
	}
	if patch.ServerURL != nil {
		nextCfg.ServerURL = *patch.ServerURL
		changed = append(changed, "server_url")
	}
	if patch.ServerTLSVerify != nil {
		v := *patch.ServerTLSVerify
		nextCfg.ServerTLSVerify = &v
		changed = append(changed, "server_tls_verify")
	}
	if patch.ReconnectInitialSec != nil {
		nextCfg.ReconnectInitialSec = *patch.ReconnectInitialSec
		changed = append(changed, "reconnect_initial_sec")
	}
	if patch.ReconnectMaxSec != nil {
		nextCfg.ReconnectMaxSec = *patch.ReconnectMaxSec
		changed = append(changed, "reconnect_max_sec")
	}
	if patch.AllowedIPs != nil {
		nextCfg.AllowedIPs = append([]string(nil), (*patch.AllowedIPs)...)
		changed = append(changed, "allowed_ips")
	}
	if patch.ConsoleEnabled != nil {
		nextCfg.Console.Enabled = *patch.ConsoleEnabled
		changed = append(changed, "console.enabled")
	}
	if patch.ConsoleUser != nil {
		nextCfg.Console.User = *patch.ConsoleUser
		changed = append(changed, "console.user")
	}
	if patch.ConsoleAllowedUsers != nil {
		nextCfg.Console.AllowedUsers = append([]string(nil), (*patch.ConsoleAllowedUsers)...)
		changed = append(changed, "console.allowed_users")
	}
	if patch.ConsoleShell != nil {
		nextCfg.Console.Shell = *patch.ConsoleShell
		changed = append(changed, "console.shell")
	}
	if patch.ConsoleIdleTimeoutMinutes != nil {
		nextCfg.Console.IdleTimeoutMinutes = *patch.ConsoleIdleTimeoutMinutes
		changed = append(changed, "console.idle_timeout_minutes")
	}
	if patch.ConsoleDetachedTimeoutMinutes != nil {
		nextCfg.Console.DetachedTimeoutMinutes = *patch.ConsoleDetachedTimeoutMinutes
		changed = append(changed, "console.detached_timeout_minutes")
	}
	if patch.ConsoleBufferKB != nil {
		nextCfg.Console.BufferKB = *patch.ConsoleBufferKB
		changed = append(changed, "console.buffer_kb")
	}
	if patch.ConsoleMaxSessions != nil {
		nextCfg.Console.MaxSessions = *patch.ConsoleMaxSessions
		changed = append(changed, "console.max_sessions")
	}
	if patch.SBOMScanPaths != nil {
		nextCfg.SBOM.ScanPaths = append([]string(nil), (*patch.SBOMScanPaths)...)
		changed = append(changed, "sbom.scan_paths")
	}
	if patch.SBOMMaxDepth != nil {
		nextCfg.SBOM.MaxDepth = *patch.SBOMMaxDepth
		changed = append(changed, "sbom.max_depth")
	}
	if patch.SBOMIncludeDocker != nil {
		v := *patch.SBOMIncludeDocker
		nextCfg.SBOM.IncludeDocker = &v
		changed = append(changed, "sbom.include_docker")
	}
	if patch.SBOMDockerScanPaths != nil {
		nextCfg.SBOM.DockerScanPaths = append([]string(nil), (*patch.SBOMDockerScanPaths)...)
		changed = append(changed, "sbom.docker_scan_paths")
	}
	if patch.SBOMDockerMaxContainers != nil {
		nextCfg.SBOM.DockerMaxContainers = *patch.SBOMDockerMaxContainers
		changed = append(changed, "sbom.docker_max_containers")
	}
	if patch.LogsEnableJournald != nil {
		nextCfg.Logs.EnableJournald = *patch.LogsEnableJournald
		changed = append(changed, "logs.enable_journald")
	}
	if patch.LogsAllowedPaths != nil {
		nextCfg.Logs.AllowedPaths = append([]string(nil), (*patch.LogsAllowedPaths)...)
		changed = append(changed, "logs.allowed_paths")
	}
	if patch.FileAuditEnabled != nil {
		v := *patch.FileAuditEnabled
		nextCfg.FileAudit.Enabled = &v
		changed = append(changed, "file_audit.enabled")
	}
	if patch.FileAuditWatchPaths != nil {
		nextCfg.FileAudit.WatchPaths = append([]string(nil), (*patch.FileAuditWatchPaths)...)
		changed = append(changed, "file_audit.watch_paths")
	}
	if patch.FileAuditExcludePaths != nil {
		nextCfg.FileAudit.ExcludePaths = append([]string(nil), (*patch.FileAuditExcludePaths)...)
		changed = append(changed, "file_audit.exclude_paths")
	}
	if patch.FileAuditEvents != nil {
		nextCfg.FileAudit.Events = append([]string(nil), (*patch.FileAuditEvents)...)
		changed = append(changed, "file_audit.events")
	}
	if patch.FileAuditWatchDocker != nil {
		v := *patch.FileAuditWatchDocker
		nextCfg.FileAudit.WatchDocker = &v
		changed = append(changed, "file_audit.watch_docker")
	}
	return changed, nil
}

func (s *AgentServer) handlePostAgentConfig(w http.ResponseWriter, r *http.Request) {
	if !s.updating.CompareAndSwap(false, true) {
		http.Error(w, "agent update or config change already in progress", http.StatusConflict)
		return
	}

	shouldRestart := true
	succeeded := false
	defer func() {
		if !(succeeded && shouldRestart) {
			s.updating.Store(false)
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxAgentConfigBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var patch AgentConfigPatch
	if err := dec.Decode(&patch); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "config patch exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, fmt.Sprintf("invalid config patch json: %v", err), http.StatusBadRequest)
		return
	}
	// Reject unexpected trailing JSON values/tokens after the object.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		http.Error(w, "invalid config patch json: unexpected trailing data", http.StatusBadRequest)
		return
	}

	if patch.Restart != nil {
		shouldRestart = *patch.Restart
	}

	if err := validatePatchBounds(&patch); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	cfgPath := s.currentConfigPath()
	if strings.TrimSpace(cfgPath) == "" {
		http.Error(w, "config path is not configured", http.StatusInternalServerError)
		return
	}

	var baseCfg *config.Config
	origBytes, readErr := os.ReadFile(cfgPath)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			s.cfgMu.RLock()
			baseCfg = s.cfg.Clone()
			s.cfgMu.RUnlock()
		} else {
			http.Error(w, fmt.Sprintf("read existing config %s: %v", cfgPath, readErr), http.StatusInternalServerError)
			return
		}
	} else {
		loaded, loadErr := config.Load(cfgPath)
		if loadErr != nil {
			http.Error(w, fmt.Sprintf("load existing config %s: %v", cfgPath, loadErr), http.StatusInternalServerError)
			return
		}
		baseCfg = loaded
	}

	if baseCfg == nil {
		http.Error(w, "base config unavailable", http.StatusInternalServerError)
		return
	}

	nextCfg := baseCfg.Clone()
	changedKeys, err := applyConfigPatch(nextCfg, &patch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if len(changedKeys) == 0 {
		http.Error(w, "no config fields specified", http.StatusBadRequest)
		return
	}

	if err := config.ValidateAndNormalize(nextCfg); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if nextCfg.Mode == "reverse" {
		nextCfg.Listen = ""
		nextCfg.AllowedIPs = nil
		nextCfg.AllowedNets = nil
		nextCfg.TLS = config.TLSConfig{}
	}

	yamlBytes, err := yaml.Marshal(nextCfg)
	if err != nil {
		http.Error(w, fmt.Sprintf("marshal config yaml: %v", err), http.StatusInternalServerError)
		return
	}

	targetDir := filepath.Dir(cfgPath)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		http.Error(w, fmt.Sprintf("ensure config directory %s: %v", targetDir, err), http.StatusInternalServerError)
		return
	}
	tmpFile, err := os.CreateTemp(targetDir, ".config.yaml.update-*")
	if err != nil {
		http.Error(w, fmt.Sprintf("create temp config in %s: %v", targetDir, err), http.StatusInternalServerError)
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = tmpFile.Close()
		http.Error(w, fmt.Sprintf("chmod temp config: %v", err), http.StatusInternalServerError)
		return
	}
	if _, err := tmpFile.Write(yamlBytes); err != nil {
		_ = tmpFile.Close()
		http.Error(w, fmt.Sprintf("write temp config: %v", err), http.StatusInternalServerError)
		return
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		http.Error(w, fmt.Sprintf("sync temp config: %v", err), http.StatusInternalServerError)
		return
	}
	if err := tmpFile.Close(); err != nil {
		http.Error(w, fmt.Sprintf("close temp config: %v", err), http.StatusInternalServerError)
		return
	}

	if _, err := config.Load(tmpPath); err != nil {
		http.Error(w, fmt.Sprintf("staged config round-trip validation failed: %v", err), http.StatusUnprocessableEntity)
		return
	}

	if readErr == nil {
		bakPath := cfgPath + ".bak"
		if err := os.WriteFile(bakPath, origBytes, 0o600); err != nil {
			http.Error(w, fmt.Sprintf("write backup config %s: %v", bakPath, err), http.StatusInternalServerError)
			return
		}
		_ = os.Chmod(bakPath, 0o600)
	}

	if err := os.Rename(tmpPath, cfgPath); err != nil {
		http.Error(w, fmt.Sprintf("replace config %s: %v", cfgPath, err), http.StatusInternalServerError)
		return
	}
	if err := os.Chmod(cfgPath, 0o600); err != nil {
		http.Error(w, fmt.Sprintf("chmod config %s: %v", cfgPath, err), http.StatusInternalServerError)
		return
	}
	cleanupTmp = false
	succeeded = true

	if !shouldRestart {
		s.cfgMu.Lock()
		s.cfg = nextCfg
		s.cfgMu.Unlock()
		if s.consoleH != nil {
			s.consoleH.UpdateConfig(nextCfg.Console)
		}
		if s.fileAudit != nil {
			s.fileAudit.UpdateConfig(nextCfg.FileAudit)
		}
	}

	log.Printf("Agent config updated at %s (changed_keys=%s, restart=%t)", cfgPath, strings.Join(changedKeys, ","), shouldRestart)

	statusStr := "restarting"
	if !shouldRestart {
		statusStr = "updated"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       statusStr,
		"changed_keys": changedKeys,
		"config_path":  cfgPath,
		"restart":      shouldRestart,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	if shouldRestart {
		delay := s.shutdownDelay
		if delay <= 0 {
			delay = 200 * time.Millisecond
		}
		time.AfterFunc(delay, s.requestShutdown)
	}
}
