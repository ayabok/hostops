package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type TLSConfig struct {
	Enabled           bool   `yaml:"enabled"`
	AutoSelfSigned    bool   `yaml:"auto_self_signed"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	ClientCAFile      string `yaml:"client_ca_file"`
	RequireClientCert bool   `yaml:"require_client_cert"`
}

const (
	DefaultSBOMDockerMaxContainers = 32
)

type SBOMConfig struct {
	ScanPaths           []string `yaml:"scan_paths"`
	MaxDepth            int      `yaml:"max_depth"`
	IncludeDocker       *bool    `yaml:"include_docker,omitempty"`
	DockerScanPaths     []string `yaml:"docker_scan_paths,omitempty"`
	DockerMaxContainers int      `yaml:"docker_max_containers,omitempty"`
}

func (s *SBOMConfig) EffectiveIncludeDocker() bool {
	if s == nil || s.IncludeDocker == nil {
		return true
	}
	return *s.IncludeDocker
}

type LogsConfig struct {
	EnableJournald bool     `yaml:"enable_journald"`
	AllowedPaths   []string `yaml:"allowed_paths"`
}

const (
	DefaultConsoleBufferKB = 512
	MinConsoleBufferKB     = 64
	MaxConsoleBufferKB     = 4096
)

type ConsoleConfig struct {
	Enabled                bool     `yaml:"enabled"`
	Shell                  string   `yaml:"shell"`
	User                   string   `yaml:"user"`
	AllowedUsers           []string `yaml:"allowed_users,omitempty"`
	IdleTimeoutMinutes     int      `yaml:"idle_timeout_minutes"`
	DetachedTimeoutMinutes int      `yaml:"detached_timeout_minutes,omitempty"`
	BufferKB               int      `yaml:"buffer_kb,omitempty"`
	MaxSessions            int      `yaml:"max_sessions"`
}

const (
	DefaultFileAuditMaxWatches      = 2048
	DefaultFileAuditMaxEvents       = 2000
	DefaultFileAuditReadDebounceSec = 10
)

type FileAuditConfig struct {
	Enabled         *bool    `yaml:"enabled,omitempty"`
	WatchPaths      []string `yaml:"watch_paths,omitempty"`
	ExcludePaths    []string `yaml:"exclude_paths,omitempty"`
	Events          []string `yaml:"events,omitempty"`
	WatchDocker     *bool    `yaml:"watch_docker,omitempty"`
	MaxWatches      int      `yaml:"max_watches,omitempty"`
	MaxEvents       int      `yaml:"max_events,omitempty"`
	ReadDebounceSec int      `yaml:"read_debounce_sec,omitempty"`
}

func (f *FileAuditConfig) EffectiveEnabled() bool {
	if f == nil || f.Enabled == nil {
		return true
	}
	return *f.Enabled
}

func (f *FileAuditConfig) EffectiveWatchDocker() bool {
	if f == nil || f.WatchDocker == nil {
		return true
	}
	return *f.WatchDocker
}

const (
	DefaultTrafficMonitorMaxEvents = 5000
	DefaultTrafficMonitorStateFile = "/var/lib/hostops-agent/traffic_rules.json"
)

type TrafficMonitorConfig struct {
	Enabled   *bool  `yaml:"enabled,omitempty"`
	StateFile string `yaml:"state_file,omitempty"`
	MaxEvents int    `yaml:"max_events,omitempty"`
}

func (t *TrafficMonitorConfig) EffectiveEnabled() bool {
	if t == nil || t.Enabled == nil {
		return true
	}
	return *t.Enabled
}

const (
	DefaultOsUpdatesCheckTimeoutSec = 120
	DefaultOsUpdatesApplyTimeoutSec = 900
)

type OsUpdatesConfig struct {
	Enabled         *bool `yaml:"enabled,omitempty"`
	AllowApply      *bool `yaml:"allow_apply,omitempty"`
	AllowReboot     *bool `yaml:"allow_reboot,omitempty"`
	CheckTimeoutSec int   `yaml:"check_timeout_sec,omitempty"`
	ApplyTimeoutSec int   `yaml:"apply_timeout_sec,omitempty"`
}

func (o *OsUpdatesConfig) EffectiveEnabled() bool {
	if o == nil || o.Enabled == nil {
		return true
	}
	return *o.Enabled
}

func (o *OsUpdatesConfig) EffectiveAllowApply() bool {
	if o == nil || o.AllowApply == nil {
		return true
	}
	return *o.AllowApply
}

func (o *OsUpdatesConfig) EffectiveAllowReboot() bool {
	if o == nil || o.AllowReboot == nil {
		return true
	}
	return *o.AllowReboot
}

func (o *OsUpdatesConfig) EffectiveCheckTimeoutSec() int {
	if o == nil || o.CheckTimeoutSec <= 0 {
		return DefaultOsUpdatesCheckTimeoutSec
	}
	if o.CheckTimeoutSec < 15 {
		return 15
	}
	if o.CheckTimeoutSec > 600 {
		return 600
	}
	return o.CheckTimeoutSec
}

func (o *OsUpdatesConfig) EffectiveApplyTimeoutSec() int {
	if o == nil || o.ApplyTimeoutSec <= 0 {
		return DefaultOsUpdatesApplyTimeoutSec
	}
	if o.ApplyTimeoutSec < 60 {
		return 60
	}
	if o.ApplyTimeoutSec > 3600 {
		return 3600
	}
	return o.ApplyTimeoutSec
}

const DefaultOOMScoreAdjust = -500

const (
	DefaultWatchdogCheckIntervalSec       = 15
	DefaultWatchdogStallTimeoutSec        = 180
	DefaultWatchdogMaxDisconnectedMinutes = 15
)

type WatchdogConfig struct {
	Enabled                *bool `yaml:"enabled,omitempty"`
	CheckIntervalSec       int   `yaml:"check_interval_sec,omitempty"`
	StallTimeoutSec        int   `yaml:"stall_timeout_sec,omitempty"`
	MaxDisconnectedMinutes *int  `yaml:"max_disconnected_minutes,omitempty"`
}

func (w *WatchdogConfig) EffectiveEnabled() bool {
	if w == nil || w.Enabled == nil {
		return true
	}
	return *w.Enabled
}

func (w *WatchdogConfig) EffectiveMaxDisconnectedMinutes() int {
	if w == nil || w.MaxDisconnectedMinutes == nil {
		return DefaultWatchdogMaxDisconnectedMinutes
	}
	return *w.MaxDisconnectedMinutes
}

type MemoryConfig struct {
	GoMemLimitMB        int    `yaml:"go_mem_limit_mb,omitempty"`
	GOGC                int    `yaml:"gogc,omitempty"`
	OOMScoreAdjust      *int   `yaml:"oom_score_adj,omitempty"`
	ShmDir              string `yaml:"shm_dir,omitempty"`
	ShmSpillThresholdKB int    `yaml:"shm_spill_threshold_kb,omitempty"`
	ShmMaxMB            int    `yaml:"shm_max_mb,omitempty"`
}

func (m *MemoryConfig) EffectiveOOMScoreAdjust() int {
	if m == nil || m.OOMScoreAdjust == nil {
		return DefaultOOMScoreAdjust
	}
	return *m.OOMScoreAdjust
}

func (c *ConsoleConfig) IsUserAllowed(username string) bool {
	u := strings.TrimSpace(username)
	if u == "" {
		return false
	}
	if def := strings.TrimSpace(c.User); def != "" && def == u {
		return true
	}
	for _, allowed := range c.AllowedUsers {
		if strings.TrimSpace(allowed) == u {
			return true
		}
	}
	return false
}

type Config struct {
	Mode                string        `yaml:"mode,omitempty"`
	ServerURL           string        `yaml:"server_url,omitempty"`
	HostID              string        `yaml:"host_id,omitempty"`
	ProxyURL            string        `yaml:"proxy_url,omitempty"`
	ServerTLSVerify     *bool         `yaml:"server_tls_verify,omitempty"`
	ReconnectInitialSec int           `yaml:"reconnect_initial_sec,omitempty"`
	ReconnectMaxSec     int           `yaml:"reconnect_max_sec,omitempty"`
	Listen              string        `yaml:"listen,omitempty"`
	APIToken            string        `yaml:"api_token"`
	AllowedIPs          []string      `yaml:"allowed_ips,omitempty"`
	TLS                 TLSConfig     `yaml:"tls,omitempty"`
	SBOM                SBOMConfig      `yaml:"sbom"`
	Logs                LogsConfig      `yaml:"logs"`
	Console             ConsoleConfig   `yaml:"console"`
	FileAudit           FileAuditConfig      `yaml:"file_audit,omitempty"`
	TrafficMonitor      TrafficMonitorConfig `yaml:"traffic_monitor,omitempty"`
	OsUpdates           OsUpdatesConfig      `yaml:"os_updates,omitempty"`
	Memory              MemoryConfig         `yaml:"memory,omitempty"`
	Watchdog            WatchdogConfig  `yaml:"watchdog,omitempty"`

	AllowedNets []*net.IPNet `yaml:"-"`
}

func (c *Config) EffectiveServerTLSVerify() bool {
	if c.ServerTLSVerify == nil {
		return true
	}
	return *c.ServerTLSVerify
}

func DefaultConfig() *Config {
	return &Config{
		Mode:                "direct",
		ReconnectInitialSec: 1,
		ReconnectMaxSec:     30,
		Listen:              "127.0.0.1:9094",
		AllowedIPs:          []string{"127.0.0.1/32", "::1/128"},
		TLS: TLSConfig{
			Enabled:        false,
			AutoSelfSigned: true,
			CertFile:       "/etc/hostops-agent/cert.pem",
			KeyFile:        "/etc/hostops-agent/key.pem",
		},
		SBOM: SBOMConfig{
			ScanPaths:           []string{"/home", "/opt", "/srv", "/var/www"},
			MaxDepth:            5,
			DockerScanPaths:     []string{"/app", "/srv", "/opt", "/var/www", "/usr/src/app"},
			DockerMaxContainers: DefaultSBOMDockerMaxContainers,
		},
		Logs: LogsConfig{
			EnableJournald: true,
			AllowedPaths:   []string{"/var/log/*.log", "/var/log/syslog", "/var/log/auth.log", "/var/log/nginx/*.log"},
		},
		Console: ConsoleConfig{
			Enabled:                true,
			Shell:                  "/bin/bash",
			User:                   "",
			IdleTimeoutMinutes:     30,
			DetachedTimeoutMinutes: 0,
			BufferKB:               DefaultConsoleBufferKB,
			MaxSessions:            4,
		},
		FileAudit: FileAuditConfig{
			WatchPaths:      []string{"/etc/ssh", "/etc/nginx", "/etc/systemd/system"},
			ExcludePaths:    []string{"*.swp", "*.tmp", "*~", ".git", "node_modules"},
			Events:          []string{"create", "write", "read", "delete", "attrib"},
			MaxWatches:      DefaultFileAuditMaxWatches,
			MaxEvents:       DefaultFileAuditMaxEvents,
			ReadDebounceSec: DefaultFileAuditReadDebounceSec,
		},
		TrafficMonitor: TrafficMonitorConfig{
			StateFile: DefaultTrafficMonitorStateFile,
			MaxEvents: DefaultTrafficMonitorMaxEvents,
		},
		OsUpdates: OsUpdatesConfig{
			CheckTimeoutSec: DefaultOsUpdatesCheckTimeoutSec,
			ApplyTimeoutSec: DefaultOsUpdatesApplyTimeoutSec,
		},
		Memory: MemoryConfig{
			GoMemLimitMB:        64,
			GOGC:                50,
			ShmDir:              "/dev/shm/hostops-agent",
			ShmSpillThresholdKB: 64,
			ShmMaxMB:            32,
		},
		Watchdog: WatchdogConfig{
			CheckIntervalSec: DefaultWatchdogCheckIntervalSec,
			StallTimeoutSec:  DefaultWatchdogStallTimeoutSec,
		},
	}
}

func ValidateServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("server_url must be configured when mode is reverse")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("server_url contains invalid control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid server_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss" {
		return "", fmt.Errorf("server_url scheme must be http, https, ws, or wss")
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("server_url must include a hostname")
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func ValidateProxyURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("proxy_url contains invalid control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid proxy_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("proxy_url scheme must be http or https")
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("proxy_url must include a hostname")
	}
	return trimmed, nil
}

func MaskProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "<invalid-proxy-url>"
	}
	if u.User != nil {
		username := u.User.Username()
		const sentinel = "HOSTOPS_MASK_SENTINEL"
		u.User = url.UserPassword(username, sentinel)
		return strings.Replace(u.String(), ":"+sentinel+"@", ":***@", 1)
	}
	return u.String()
}

func ValidateAndNormalize(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("config must not be nil")
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode == "" {
		cfg.Mode = "direct"
	}
	if cfg.Mode != "direct" && cfg.Mode != "reverse" {
		return fmt.Errorf("unsupported mode %q (must be direct or reverse)", cfg.Mode)
	}
	if cfg.APIToken == "" {
		return fmt.Errorf("api_token must be configured")
	}
	if len(cfg.APIToken) < 16 {
		return fmt.Errorf("api_token must be at least 16 characters")
	}
	proxyURL, err := ValidateProxyURL(cfg.ProxyURL)
	if err != nil {
		return err
	}
	cfg.ProxyURL = proxyURL

	if cfg.SBOM.MaxDepth <= 0 {
		cfg.SBOM.MaxDepth = 5
	}
	cfg.SBOM.ScanPaths = normalizeStringList(cfg.SBOM.ScanPaths)
	if cfg.SBOM.DockerMaxContainers < 0 || cfg.SBOM.DockerMaxContainers > 128 {
		return fmt.Errorf("sbom.docker_max_containers must be between 0 and 128")
	}
	if cfg.SBOM.DockerMaxContainers == 0 {
		cfg.SBOM.DockerMaxContainers = DefaultSBOMDockerMaxContainers
	}
	cfg.SBOM.DockerScanPaths = normalizeStringList(cfg.SBOM.DockerScanPaths)
	for _, p := range cfg.SBOM.DockerScanPaths {
		if strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("sbom.docker_scan_paths contains invalid control characters")
		}
	}

	cfg.Console.Shell = strings.TrimSpace(cfg.Console.Shell)
	if cfg.Console.Shell == "" {
		cfg.Console.Shell = "/bin/bash"
	}
	if strings.ContainsAny(cfg.Console.Shell, "\r\n\x00") {
		return fmt.Errorf("console.shell contains invalid control characters")
	}
	if cfg.Console.IdleTimeoutMinutes <= 0 {
		cfg.Console.IdleTimeoutMinutes = 30
	}
	if cfg.Console.DetachedTimeoutMinutes < 0 || cfg.Console.DetachedTimeoutMinutes > 43200 {
		return fmt.Errorf("console.detached_timeout_minutes must be between 0 and 43200")
	}
	if cfg.Console.BufferKB == 0 {
		cfg.Console.BufferKB = DefaultConsoleBufferKB
	} else if cfg.Console.BufferKB < MinConsoleBufferKB || cfg.Console.BufferKB > MaxConsoleBufferKB {
		return fmt.Errorf("console.buffer_kb must be between %d and %d", MinConsoleBufferKB, MaxConsoleBufferKB)
	}
	if cfg.Console.MaxSessions <= 0 {
		cfg.Console.MaxSessions = 4
	}
	cfg.Console.User = strings.TrimSpace(cfg.Console.User)
	if strings.ContainsAny(cfg.Console.User, "\r\n\x00") {
		return fmt.Errorf("console.user contains invalid control characters")
	}
	cfg.Console.AllowedUsers = normalizeStringList(cfg.Console.AllowedUsers)
	for _, u := range cfg.Console.AllowedUsers {
		if strings.ContainsAny(u, "\r\n\x00") {
			return fmt.Errorf("console.allowed_users contains invalid control characters")
		}
	}

	if cfg.Mode == "reverse" {
		srvURL, err := ValidateServerURL(cfg.ServerURL)
		if err != nil {
			return err
		}
		cfg.ServerURL = srvURL
		cfg.HostID = strings.TrimSpace(cfg.HostID)
		if cfg.HostID == "" {
			return fmt.Errorf("host_id must be configured when mode is reverse")
		}
		if cfg.ReconnectInitialSec <= 0 {
			cfg.ReconnectInitialSec = 1
		}
		if cfg.ReconnectMaxSec <= 0 {
			cfg.ReconnectMaxSec = 30
		}
		if cfg.ReconnectMaxSec < cfg.ReconnectInitialSec {
			cfg.ReconnectMaxSec = cfg.ReconnectInitialSec
		}
		cfg.AllowedNets = nil
	} else {
		if cfg.TLS.Enabled && cfg.TLS.RequireClientCert && strings.TrimSpace(cfg.TLS.ClientCAFile) == "" {
			return fmt.Errorf("tls.client_ca_file must be configured when tls.require_client_cert is true")
		}
		nets, err := parseAllowedIPs(cfg.AllowedIPs)
		if err != nil {
			return err
		}
		if len(nets) == 0 {
			return fmt.Errorf("allowed_ips must contain at least one IP or CIDR")
		}
		cfg.AllowedNets = nets
	}

	cfg.Logs.AllowedPaths = normalizeStringList(cfg.Logs.AllowedPaths)
	for i, p := range cfg.Logs.AllowedPaths {
		cfg.Logs.AllowedPaths[i] = filepath.Clean(p)
	}

	if err := validateAndNormalizeMemory(&cfg.Memory); err != nil {
		return err
	}
	if err := validateAndNormalizeWatchdog(&cfg.Watchdog); err != nil {
		return err
	}
	if err := validateAndNormalizeFileAudit(&cfg.FileAudit); err != nil {
		return err
	}
	if err := validateAndNormalizeTrafficMonitor(&cfg.TrafficMonitor); err != nil {
		return err
	}
	if err := validateAndNormalizeOsUpdates(&cfg.OsUpdates); err != nil {
		return err
	}
	return nil
}

func validateAndNormalizeOsUpdates(ou *OsUpdatesConfig) error {
	if ou.CheckTimeoutSec < 0 {
		return fmt.Errorf("os_updates.check_timeout_sec must be >= 0")
	}
	ou.CheckTimeoutSec = ou.EffectiveCheckTimeoutSec()
	if ou.ApplyTimeoutSec < 0 {
		return fmt.Errorf("os_updates.apply_timeout_sec must be >= 0")
	}
	ou.ApplyTimeoutSec = ou.EffectiveApplyTimeoutSec()
	return nil
}

func validateAndNormalizeTrafficMonitor(tm *TrafficMonitorConfig) error {
	if tm.MaxEvents < 0 || tm.MaxEvents > 50000 {
		return fmt.Errorf("traffic_monitor.max_events must be between 0 and 50000")
	}
	if tm.MaxEvents == 0 {
		tm.MaxEvents = DefaultTrafficMonitorMaxEvents
	}
	if strings.ContainsAny(tm.StateFile, "\r\n\x00") {
		return fmt.Errorf("traffic_monitor.state_file contains invalid control characters")
	}
	tm.StateFile = strings.TrimSpace(tm.StateFile)
	if tm.StateFile == "" {
		tm.StateFile = DefaultTrafficMonitorStateFile
	} else {
		tm.StateFile = filepath.Clean(tm.StateFile)
	}
	return nil
}

func validateAndNormalizeFileAudit(fa *FileAuditConfig) error {
	if fa.MaxWatches < 0 || fa.MaxWatches > 65536 {
		return fmt.Errorf("file_audit.max_watches must be between 0 and 65536")
	}
	if fa.MaxWatches == 0 {
		fa.MaxWatches = DefaultFileAuditMaxWatches
	}
	if fa.MaxEvents < 0 || fa.MaxEvents > 20000 {
		return fmt.Errorf("file_audit.max_events must be between 0 and 20000")
	}
	if fa.MaxEvents == 0 {
		fa.MaxEvents = DefaultFileAuditMaxEvents
	}
	if fa.ReadDebounceSec < 0 || fa.ReadDebounceSec > 3600 {
		return fmt.Errorf("file_audit.read_debounce_sec must be between 0 and 3600")
	}
	if fa.ReadDebounceSec == 0 {
		fa.ReadDebounceSec = DefaultFileAuditReadDebounceSec
	}

	fa.WatchPaths = normalizeStringList(fa.WatchPaths)
	for i, p := range fa.WatchPaths {
		if strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("file_audit.watch_paths contains invalid control characters")
		}
		fa.WatchPaths[i] = filepath.Clean(p)
	}

	fa.ExcludePaths = normalizeStringList(fa.ExcludePaths)
	for _, p := range fa.ExcludePaths {
		if strings.ContainsAny(p, "\r\n\x00") {
			return fmt.Errorf("file_audit.exclude_paths contains invalid control characters")
		}
	}

	if fa.Events != nil {
		fa.Events = normalizeStringList(fa.Events)
		for i, ev := range fa.Events {
			evLower := strings.ToLower(ev)
			switch evLower {
			case "create", "write", "read", "delete", "attrib":
				fa.Events[i] = evLower
			default:
				return fmt.Errorf("file_audit.events contains unsupported event %q", ev)
			}
		}
	}
	if len(fa.Events) == 0 {
		fa.Events = []string{"create", "write", "read", "delete", "attrib"}
	}
	return nil
}

func validateAndNormalizeWatchdog(wd *WatchdogConfig) error {
	if wd.CheckIntervalSec < 0 || wd.CheckIntervalSec > 3600 {
		return fmt.Errorf("watchdog.check_interval_sec must be between 0 and 3600")
	}
	if wd.CheckIntervalSec == 0 {
		wd.CheckIntervalSec = DefaultWatchdogCheckIntervalSec
	}
	if wd.StallTimeoutSec < 0 || wd.StallTimeoutSec > 86400 {
		return fmt.Errorf("watchdog.stall_timeout_sec must be between 0 and 86400")
	}
	if wd.StallTimeoutSec == 0 {
		wd.StallTimeoutSec = DefaultWatchdogStallTimeoutSec
	}
	if wd.StallTimeoutSec < wd.CheckIntervalSec {
		return fmt.Errorf("watchdog.stall_timeout_sec must be >= watchdog.check_interval_sec")
	}
	if wd.MaxDisconnectedMinutes != nil && (*wd.MaxDisconnectedMinutes < 0 || *wd.MaxDisconnectedMinutes > 10080) {
		return fmt.Errorf("watchdog.max_disconnected_minutes must be between 0 and 10080")
	}
	return nil
}

func validateAndNormalizeMemory(mem *MemoryConfig) error {
	if mem.GoMemLimitMB < 0 || mem.GoMemLimitMB > 65536 {
		return fmt.Errorf("memory.go_mem_limit_mb must be between 0 and 65536")
	}
	if mem.GoMemLimitMB == 0 {
		mem.GoMemLimitMB = 64
	}
	if mem.GOGC < 0 || mem.GOGC > 1000 {
		return fmt.Errorf("memory.gogc must be between 0 and 1000")
	}
	if mem.GOGC == 0 {
		mem.GOGC = 50
	}
	if mem.OOMScoreAdjust != nil && (*mem.OOMScoreAdjust < -1000 || *mem.OOMScoreAdjust > 1000) {
		return fmt.Errorf("memory.oom_score_adj must be between -1000 and 1000")
	}
	if strings.ContainsAny(mem.ShmDir, "\r\n\x00") {
		return fmt.Errorf("memory.shm_dir contains invalid control characters")
	}
	mem.ShmDir = strings.TrimSpace(mem.ShmDir)
	if mem.ShmDir == "" {
		mem.ShmDir = "/dev/shm/hostops-agent"
	} else {
		mem.ShmDir = filepath.Clean(mem.ShmDir)
	}
	if mem.ShmSpillThresholdKB < 0 || mem.ShmSpillThresholdKB > 1048576 {
		return fmt.Errorf("memory.shm_spill_threshold_kb must be between 0 and 1048576")
	}
	if mem.ShmSpillThresholdKB == 0 {
		mem.ShmSpillThresholdKB = 64
	}
	if mem.ShmMaxMB < 0 || mem.ShmMaxMB > 4096 {
		return fmt.Errorf("memory.shm_max_mb must be between 0 and 4096")
	}
	if mem.ShmMaxMB == 0 {
		mem.ShmMaxMB = 32
	}
	return nil
}

func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	if c.ServerTLSVerify != nil {
		v := *c.ServerTLSVerify
		cp.ServerTLSVerify = &v
	}
	if c.Memory.OOMScoreAdjust != nil {
		v := *c.Memory.OOMScoreAdjust
		cp.Memory.OOMScoreAdjust = &v
	}
	if c.Watchdog.Enabled != nil {
		v := *c.Watchdog.Enabled
		cp.Watchdog.Enabled = &v
	}
	if c.Watchdog.MaxDisconnectedMinutes != nil {
		v := *c.Watchdog.MaxDisconnectedMinutes
		cp.Watchdog.MaxDisconnectedMinutes = &v
	}
	if c.FileAudit.Enabled != nil {
		v := *c.FileAudit.Enabled
		cp.FileAudit.Enabled = &v
	}
	if c.TrafficMonitor.Enabled != nil {
		v := *c.TrafficMonitor.Enabled
		cp.TrafficMonitor.Enabled = &v
	}
	if c.OsUpdates.Enabled != nil {
		v := *c.OsUpdates.Enabled
		cp.OsUpdates.Enabled = &v
	}
	if c.OsUpdates.AllowApply != nil {
		v := *c.OsUpdates.AllowApply
		cp.OsUpdates.AllowApply = &v
	}
	if c.OsUpdates.AllowReboot != nil {
		v := *c.OsUpdates.AllowReboot
		cp.OsUpdates.AllowReboot = &v
	}
	if c.FileAudit.WatchDocker != nil {
		v := *c.FileAudit.WatchDocker
		cp.FileAudit.WatchDocker = &v
	}
	if c.FileAudit.WatchPaths != nil {
		cp.FileAudit.WatchPaths = append([]string(nil), c.FileAudit.WatchPaths...)
	}
	if c.FileAudit.ExcludePaths != nil {
		cp.FileAudit.ExcludePaths = append([]string(nil), c.FileAudit.ExcludePaths...)
	}
	if c.FileAudit.Events != nil {
		cp.FileAudit.Events = append([]string(nil), c.FileAudit.Events...)
	}
	if c.AllowedIPs != nil {
		cp.AllowedIPs = append([]string(nil), c.AllowedIPs...)
	}
	if c.SBOM.IncludeDocker != nil {
		v := *c.SBOM.IncludeDocker
		cp.SBOM.IncludeDocker = &v
	}
	if c.SBOM.ScanPaths != nil {
		cp.SBOM.ScanPaths = append([]string(nil), c.SBOM.ScanPaths...)
	}
	if c.SBOM.DockerScanPaths != nil {
		cp.SBOM.DockerScanPaths = append([]string(nil), c.SBOM.DockerScanPaths...)
	}
	if c.Logs.AllowedPaths != nil {
		cp.Logs.AllowedPaths = append([]string(nil), c.Logs.AllowedPaths...)
	}
	if c.Console.AllowedUsers != nil {
		cp.Console.AllowedUsers = append([]string(nil), c.Console.AllowedUsers...)
	}
	if c.AllowedNets != nil {
		cp.AllowedNets = make([]*net.IPNet, len(c.AllowedNets))
		for i, ipNet := range c.AllowedNets {
			if ipNet == nil {
				continue
			}
			ipCopy := append(net.IP(nil), ipNet.IP...)
			maskCopy := append(net.IPMask(nil), ipNet.Mask...)
			cp.AllowedNets[i] = &net.IPNet{IP: ipCopy, Mask: maskCopy}
		}
	}
	return &cp
}

func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config yaml: %w", err)
		}
	}
	if err := ValidateAndNormalize(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseAllowedIPs(entries []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(trimmed)
		if err != nil {
			ip := net.ParseIP(trimmed)
			if ip == nil {
				return nil, fmt.Errorf("invalid allowed_ips entry %q", entry)
			}
			mask := net.CIDRMask(32, 32)
			if ip.To4() == nil {
				mask = net.CIDRMask(128, 128)
			}
			ipNet = &net.IPNet{IP: ip, Mask: mask}
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

func normalizeStringList(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "ho_" + hex.EncodeToString(buf), nil
}
