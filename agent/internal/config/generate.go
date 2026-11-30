package config

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBinPath    = "/usr/local/bin/hostops-agent"
	DefaultConfigPath = "/etc/hostops-agent/config.yaml"
)

type ConfigOptions struct {
	Mode                string
	ServerURL           string
	HostID              string
	ProxyURL            string
	ServerTLSVerify     *bool
	Listen              string
	APIToken            string
	AllowedIPs          []string
	TLSEnabled          bool
	AutoSelfSigned      bool
	TLSCertFile         string
	TLSKeyFile          string
	ClientCAFile        string
	RequireClientCert   bool
	ConsoleUser         string
	ConsoleAllowedUsers []string
	ConsoleShell        string
}

type ServiceOptions struct {
	BinPath    string
	ConfigPath string
}

var serviceTemplate = template.Must(template.New("systemd").Parse(`[Unit]
Description=HostOps System & SBOM Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={{.ExecStart}}
Restart=always
RestartSec=5
LimitNOFILE=65536
OOMScoreAdjust=-500
NotifyAccess=main
WatchdogSec=120
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`))

// ParseCSVList splits a comma-separated CLI value into non-empty trimmed entries.
func ParseCSVList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// BuildConfig constructs a validated Config with overrides applied over DefaultConfig.
func BuildConfig(opts ConfigOptions) (*Config, error) {
	cfg := DefaultConfig()
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "direct"
	}
	if mode != "direct" && mode != "reverse" {
		return nil, fmt.Errorf("unsupported mode %q (must be direct or reverse)", opts.Mode)
	}
	cfg.Mode = mode

	if v := strings.TrimSpace(opts.APIToken); v != "" {
		cfg.APIToken = v
	} else {
		tok, err := GenerateToken()
		if err != nil {
			return nil, fmt.Errorf("generate api_token: %w", err)
		}
		cfg.APIToken = tok
	}

	proxyURL, err := ValidateProxyURL(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	cfg.ProxyURL = proxyURL

	if mode == "reverse" {
		srvURL, err := ValidateServerURL(opts.ServerURL)
		if err != nil {
			return nil, err
		}
		hostID := strings.TrimSpace(opts.HostID)
		if hostID == "" {
			return nil, fmt.Errorf("host_id (--host-id) must be configured when mode is reverse")
		}
		cfg.ServerURL = srvURL
		cfg.HostID = hostID
		verify := true
		if opts.ServerTLSVerify != nil {
			verify = *opts.ServerTLSVerify
		}
		cfg.ServerTLSVerify = &verify
		cfg.ReconnectInitialSec = 1
		cfg.ReconnectMaxSec = 30
		cfg.Listen = ""
		cfg.AllowedIPs = nil
		cfg.AllowedNets = nil
		cfg.TLS = TLSConfig{}
	} else {
		if v := strings.TrimSpace(opts.Listen); v != "" {
			cfg.Listen = v
		}
		if len(opts.AllowedIPs) > 0 {
			cleaned := make([]string, 0, len(opts.AllowedIPs))
			for _, entry := range opts.AllowedIPs {
				if trimmed := strings.TrimSpace(entry); trimmed != "" {
					cleaned = append(cleaned, trimmed)
				}
			}
			if len(cleaned) > 0 {
				cfg.AllowedIPs = cleaned
			}
		}
		nets, err := parseAllowedIPs(cfg.AllowedIPs)
		if err != nil {
			return nil, err
		}
		cfg.AllowedNets = nets

		cfg.TLS.Enabled = opts.TLSEnabled
		cfg.TLS.AutoSelfSigned = opts.AutoSelfSigned
		if v := strings.TrimSpace(opts.TLSCertFile); v != "" {
			cfg.TLS.CertFile = v
		}
		if v := strings.TrimSpace(opts.TLSKeyFile); v != "" {
			cfg.TLS.KeyFile = v
		}
		if v := strings.TrimSpace(opts.ClientCAFile); v != "" {
			cfg.TLS.ClientCAFile = v
		}
		cfg.TLS.RequireClientCert = opts.RequireClientCert

		if cfg.TLS.RequireClientCert && !cfg.TLS.Enabled {
			return nil, fmt.Errorf("tls must be enabled (--tls) when require_client_cert is true")
		}
		if cfg.TLS.RequireClientCert && cfg.TLS.ClientCAFile == "" {
			return nil, fmt.Errorf("tls.client_ca_file (--tls-ca) must be set when require_client_cert is true")
		}
	}

	if v := strings.TrimSpace(opts.ConsoleUser); v != "" {
		cfg.Console.User = v
	}
	if len(opts.ConsoleAllowedUsers) > 0 {
		cfg.Console.AllowedUsers = normalizeStringList(opts.ConsoleAllowedUsers)
	}
	if v := strings.TrimSpace(opts.ConsoleShell); v != "" {
		cfg.Console.Shell = v
	}
	return cfg, nil
}

// RenderConfigYAML builds and marshals a HostOps agent config.yaml document.
func RenderConfigYAML(opts ConfigOptions) ([]byte, error) {
	cfg, err := BuildConfig(opts)
	if err != nil {
		return nil, err
	}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal config yaml: %w", err)
	}
	return raw, nil
}

func validateUnitPath(label, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%s cannot be empty", label)
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("%s contains invalid control characters", label)
	}
	return trimmed, nil
}

func formatSystemdArg(arg string) string {
	escaped := strings.ReplaceAll(arg, "%", "%%")
	if strings.ContainsAny(escaped, " \t\"'\\") {
		return strconv.Quote(escaped)
	}
	return escaped
}

// RenderSystemdService renders a systemd unit file for hostops-agent.
func RenderSystemdService(opts ServiceOptions) (string, error) {
	binPath := opts.BinPath
	if strings.TrimSpace(binPath) == "" {
		binPath = DefaultBinPath
	}
	cfgPath := opts.ConfigPath
	if strings.TrimSpace(cfgPath) == "" {
		cfgPath = DefaultConfigPath
	}
	var err error
	if binPath, err = validateUnitPath("bin-path", binPath); err != nil {
		return "", err
	}
	if cfgPath, err = validateUnitPath("config", cfgPath); err != nil {
		return "", err
	}

	execStart := fmt.Sprintf("%s --config %s", formatSystemdArg(binPath), formatSystemdArg(cfgPath))
	var buf bytes.Buffer
	if err := serviceTemplate.Execute(&buf, struct{ ExecStart string }{ExecStart: execStart}); err != nil {
		return "", fmt.Errorf("render service unit: %w", err)
	}
	return buf.String(), nil
}
