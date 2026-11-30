package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hostops-agent/internal/collector"
	"hostops-agent/internal/config"
	"hostops-agent/internal/server"
	"hostops-agent/internal/shm"
	"hostops-agent/internal/watchdog"
)

var version = "0.1.0"

type cliOptions struct {
	cfgPath           string
	showVer           bool
	genToken          bool
	genConfig         bool
	genService        bool
	outPath           string
	force             bool
	mode              string
	serverURL         string
	hostID            string
	proxyURL          string
	serverTLSVerify   bool
	listen            string
	apiToken          string
	allowedIPs        string
	tlsEnabled        bool
	autoSelfSigned    bool
	tlsCert           string
	tlsKey            string
	tlsCA             string
	requireClientCert   bool
	consoleUser         string
	consoleAllowedUsers string
	consoleShell        string
	binPath             string
}

func parseCLIOptions(args []string, stderr io.Writer) (*cliOptions, error) {
	fs := flag.NewFlagSet("hostops-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)

	opts := &cliOptions{}
	fs.StringVar(&opts.cfgPath, "config", config.DefaultConfigPath, "path to YAML config file")
	fs.BoolVar(&opts.showVer, "version", false, "print version and exit")
	fs.BoolVar(&opts.genToken, "gen-token", false, "generate a secure API token and exit")
	fs.BoolVar(&opts.genConfig, "gen-config", false, "generate config.yaml and exit")
	fs.BoolVar(&opts.genService, "gen-service", false, "generate systemd hostops-agent.service and exit")
	fs.StringVar(&opts.outPath, "out", "", "output file path for --gen-config or --gen-service (default: stdout)")
	fs.StringVar(&opts.outPath, "o", "", "shorthand for --out")
	fs.BoolVar(&opts.force, "force", false, "overwrite existing output file when --out/-o is specified")

	fs.StringVar(&opts.mode, "mode", "direct", "agent connection mode for --gen-config (direct or reverse)")
	fs.StringVar(&opts.serverURL, "server-url", "", "management server URL for reverse mode in --gen-config")
	fs.StringVar(&opts.hostID, "host-id", "", "host ID for reverse mode in --gen-config")
	fs.StringVar(&opts.proxyURL, "proxy-url", "", "HTTP/HTTPS proxy URL for reverse mode in --gen-config")
	fs.BoolVar(&opts.serverTLSVerify, "server-tls-verify", true, "verify management server TLS certificate in reverse mode")
	fs.StringVar(&opts.listen, "listen", "", "override listen address for --gen-config")
	fs.StringVar(&opts.apiToken, "api-token", "", "override api_token for --gen-config (default: auto-generated)")
	fs.StringVar(&opts.allowedIPs, "allowed-ips", "", "comma-separated allowed IP/CIDR entries for --gen-config")
	fs.BoolVar(&opts.tlsEnabled, "tls", false, "enable TLS in generated config.yaml")
	fs.BoolVar(&opts.autoSelfSigned, "auto-self-signed", true, "enable auto_self_signed in generated config.yaml")
	fs.StringVar(&opts.tlsCert, "tls-cert", "", "override tls.cert_file for --gen-config")
	fs.StringVar(&opts.tlsKey, "tls-key", "", "override tls.key_file for --gen-config")
	fs.StringVar(&opts.tlsCA, "tls-ca", "", "override tls.client_ca_file for mTLS client verification in --gen-config")
	fs.BoolVar(&opts.requireClientCert, "require-client-cert", false, "require mTLS client certificate in generated config.yaml")
	fs.StringVar(&opts.consoleUser, "console-user", "", "override console.user for --gen-config")
	fs.StringVar(&opts.consoleAllowedUsers, "console-allowed-users", "", "comma-separated additional allowed console OS users for --gen-config")
	fs.StringVar(&opts.consoleShell, "console-shell", "", "override console.shell for --gen-config")
	fs.StringVar(&opts.binPath, "bin-path", config.DefaultBinPath, "agent binary path for ExecStart in --gen-service")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	modes := 0
	for _, m := range []bool{opts.showVer, opts.genToken, opts.genConfig, opts.genService} {
		if m {
			modes++
		}
	}
	if modes > 1 {
		return nil, fmt.Errorf("--version, --gen-token, --gen-config, and --gen-service are mutually exclusive")
	}
	return opts, nil
}

func writeOutputFile(path string, data []byte, perm os.FileMode, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("output file %q already exists (use --force to overwrite)", path)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat output file %q: %w", path, err)
		}
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return fmt.Errorf("write output file %q: %w", path, err)
	}
	// Ensure exact permissions even when overwriting an existing file.
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("chmod output file %q: %w", path, err)
	}
	return nil
}

func runUtilityCommand(opts *cliOptions, stdout io.Writer) (handled bool, err error) {
	if opts.showVer {
		_, err := fmt.Fprintf(stdout, "hostops-agent %s\n", version)
		return true, err
	}
	if opts.genToken {
		tok, err := config.GenerateToken()
		if err != nil {
			return true, fmt.Errorf("generate token: %w", err)
		}
		_, err = fmt.Fprintln(stdout, tok)
		return true, err
	}
	if opts.genConfig {
		apiToken := opts.apiToken
		if apiToken == "" {
			apiToken = os.Getenv("HOSTOPS_API_TOKEN")
		}
		proxyURL := opts.proxyURL
		if proxyURL == "" {
			proxyURL = os.Getenv("HOSTOPS_PROXY_URL")
		}
		var srvVerify *bool
		if opts.mode == "reverse" || !opts.serverTLSVerify {
			v := opts.serverTLSVerify
			srvVerify = &v
		}
		raw, err := config.RenderConfigYAML(config.ConfigOptions{
			Mode:              opts.mode,
			ServerURL:         opts.serverURL,
			HostID:            opts.hostID,
			ProxyURL:          proxyURL,
			ServerTLSVerify:   srvVerify,
			Listen:            opts.listen,
			APIToken:          apiToken,
			AllowedIPs:        config.ParseCSVList(opts.allowedIPs),
			TLSEnabled:        opts.tlsEnabled,
			AutoSelfSigned:    opts.autoSelfSigned,
			TLSCertFile:       opts.tlsCert,
			TLSKeyFile:        opts.tlsKey,
			ClientCAFile:      opts.tlsCA,
			RequireClientCert:   opts.requireClientCert,
			ConsoleUser:         opts.consoleUser,
			ConsoleAllowedUsers: config.ParseCSVList(opts.consoleAllowedUsers),
			ConsoleShell:        opts.consoleShell,
		})
		if err != nil {
			return true, err
		}
		if opts.outPath != "" {
			return true, writeOutputFile(opts.outPath, raw, 0o600, opts.force)
		}
		_, err = stdout.Write(raw)
		return true, err
	}
	if opts.genService {
		unit, err := config.RenderSystemdService(config.ServiceOptions{
			BinPath:    opts.binPath,
			ConfigPath: opts.cfgPath,
		})
		if err != nil {
			return true, err
		}
		if opts.outPath != "" {
			return true, writeOutputFile(opts.outPath, []byte(unit), 0o644, opts.force)
		}
		_, err = io.WriteString(stdout, unit)
		return true, err
	}
	return false, nil
}

func main() {
	opts, err := parseCLIOptions(os.Args[1:], os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Fatalf("cli error: %v", err)
	}

	handled, err := runUtilityCommand(opts, os.Stdout)
	if err != nil {
		log.Fatalf("%v", err)
	}
	if handled {
		return
	}

	cfg, err := config.Load(opts.cfgPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	memSummary := applyMemoryTuning(cfg.Memory)
	oomDesc := applyOOMScoreAdjust(selfOOMScoreAdjPath, cfg.Memory)
	shmStore, shmErr := shm.NewStore(cfg.Memory.ShmDir, int64(cfg.Memory.ShmMaxMB)*1024*1024)
	if shmErr != nil {
		log.Printf("Warning: failed to initialize shm store (%v); running without /dev/shm offload (%s, oom_score_adj=%s)",
			shmErr, memSummary, oomDesc)
	} else {
		_ = shmStore.CleanupStale()
		defer shmStore.Close()
		log.Printf("Memory protection active (%s, oom_score_adj=%s, shm_dir=%s, fallback=%t, shm_max_mb=%d)",
			memSummary, oomDesc, shmStore.Dir(), shmStore.IsFallback(), cfg.Memory.ShmMaxMB)
	}

	stopCh := make(chan struct{})
	dockerCol := collector.NewDockerCollector("")
	storageCol := collector.NewStorageCollector()
	proxmoxCol := collector.NewProxmoxCollector()
	cephCol := collector.NewCephCollector()
	hwStorageCol := collector.NewHardwareStorageCollector()
	fileAudit := collector.NewFileAuditWatcher(cfg.FileAudit, dockerCol)
	go fileAudit.Run(stopCh)
	trafficMon := collector.NewTrafficMonitor(cfg.TrafficMonitor)
	go trafficMon.Run(stopCh)

	tel := collector.NewTelemetrySampler()
	tel.SetDockerCollector(dockerCol)
	tel.SetStorageCollector(storageCol)
	tel.SetProxmoxCollector(proxmoxCol)
	tel.SetCephCollector(cephCol)
	tel.SetHardwareStorageCollector(hwStorageCol)
	tel.SetFileAuditWatcher(fileAudit)
	tel.Sample()
	go tel.Start(stopCh)

	agentSrv := server.NewAgentServerWithStore(cfg, version, tel, shmStore)
	agentSrv.SetDockerCollector(dockerCol)
	agentSrv.SetStorageCollector(storageCol)
	agentSrv.SetProxmoxCollector(proxmoxCol)
	agentSrv.SetCephCollector(cephCol)
	agentSrv.SetHardwareStorageCollector(hwStorageCol)
	agentSrv.SetFileAuditWatcher(fileAudit)
	agentSrv.SetTrafficMonitor(trafficMon)
	agentSrv.SetConfigPath(opts.cfgPath)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	if cfg.Mode == "reverse" {
		proxyDesc := "direct/env"
		if cfg.ProxyURL != "" {
			proxyDesc = config.MaskProxyURL(cfg.ProxyURL)
		}
		log.Printf("hostops-agent %s starting in reverse mode (server=%s host_id=%s proxy=%s, no listening port)", version, cfg.ServerURL, cfg.HostID, proxyDesc)
		rev := server.NewReverseClient(cfg, agentSrv)
		go rev.Run(stopCh)
		startWatchdog(cfg, stopCh, shmStore, tel, rev)

		select {
		case <-sigCh:
		case <-agentSrv.ShutdownCh():
			log.Println("Self-update applied; shutting down for service restart...")
		}

		log.Println("Shutting down hostops-agent...")
		close(stopCh)
		agentSrv.ConsoleHandler().Shutdown()
		done := make(chan struct{})
		go func() {
			rev.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		return
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           agentSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	tlsCfg, fp, err := server.EnsureTLSConfig(&cfg.TLS)
	if err != nil {
		log.Fatalf("TLS setup error: %v", err)
	}
	if tlsCfg != nil {
		httpSrv.TLSConfig = tlsCfg
		log.Printf("hostops-agent %s listening on https://%s (TLS SHA-256 fingerprint: %s)", version, cfg.Listen, fp)
	} else {
		log.Printf("hostops-agent %s listening on http://%s", version, cfg.Listen)
	}

	go func() {
		var serveErr error
		if tlsCfg != nil {
			serveErr = httpSrv.ListenAndServeTLS("", "")
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Fatalf("listen error: %v", serveErr)
		}
	}()

	startWatchdog(cfg, stopCh, shmStore, tel, nil)

	select {
	case <-sigCh:
	case <-agentSrv.ShutdownCh():
		log.Println("Self-update applied; shutting down for service restart...")
	}

	log.Println("Shutting down hostops-agent...")
	close(stopCh)
	agentSrv.ConsoleHandler().Shutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func startWatchdog(
	cfg *config.Config,
	stopCh <-chan struct{},
	shmStore *shm.Store,
	tel *collector.TelemetrySampler,
	rev *server.ReverseClient,
) {
	stallTimeout := time.Duration(cfg.Watchdog.StallTimeoutSec) * time.Second
	checks := []watchdog.CheckFunc{
		watchdog.TelemetryStallCheck(func() time.Time { return tel.Latest().CollectedAt }, stallTimeout),
	}
	if rev != nil {
		maxDisc := time.Duration(cfg.Watchdog.EffectiveMaxDisconnectedMinutes()) * time.Minute
		checks = append(checks, watchdog.ReverseTunnelCheck(func() (bool, time.Time, time.Duration) {
			snap := rev.HealthSnapshot()
			return snap.Connected, snap.LastProgressAt, snap.DisconnectedFor
		}, stallTimeout, maxDisc))
	}

	wd := watchdog.New(watchdog.Options{
		Enabled:       cfg.Watchdog.EffectiveEnabled(),
		CheckInterval: time.Duration(cfg.Watchdog.CheckIntervalSec) * time.Second,
		OnCleanup: func() {
			if shmStore != nil {
				_ = shmStore.Close()
			}
		},
	}, checks...)

	go wd.Run(stopCh)
	log.Printf("Watchdog active (enabled=%t, interval=%s, stall_timeout=%ds, max_disconnected=%dm, sd_notify=%t)",
		cfg.Watchdog.EffectiveEnabled(),
		wd.Interval(),
		cfg.Watchdog.StallTimeoutSec,
		cfg.Watchdog.EffectiveMaxDisconnectedMinutes(),
		wd.NotifyEnabled(),
	)
}

func applyMemoryTuning(memCfg config.MemoryConfig) string {
	limitDesc := "env:" + strings.TrimSpace(os.Getenv("GOMEMLIMIT"))
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" && memCfg.GoMemLimitMB > 0 {
		limitBytes := int64(memCfg.GoMemLimitMB) * 1024 * 1024
		debug.SetMemoryLimit(limitBytes)
		limitDesc = fmt.Sprintf("%dMiB", memCfg.GoMemLimitMB)
	} else if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		limitDesc = "default"
	}

	gogcDesc := "env:" + strings.TrimSpace(os.Getenv("GOGC"))
	if strings.TrimSpace(os.Getenv("GOGC")) == "" && memCfg.GOGC > 0 {
		debug.SetGCPercent(memCfg.GOGC)
		gogcDesc = fmt.Sprintf("%d", memCfg.GOGC)
	} else if strings.TrimSpace(os.Getenv("GOGC")) == "" {
		gogcDesc = "default"
	}

	return fmt.Sprintf("gomemlimit=%s, gogc=%s", limitDesc, gogcDesc)
}

const selfOOMScoreAdjPath = "/proc/self/oom_score_adj"

func applyOOMScoreAdjust(procPath string, memCfg config.MemoryConfig) string {
	target := memCfg.EffectiveOOMScoreAdjust()
	explicit := memCfg.OOMScoreAdjust != nil

	if raw, err := os.ReadFile(procPath); err == nil {
		if cur, parseErr := strconv.Atoi(strings.TrimSpace(string(raw))); parseErr == nil {
			if cur == target {
				return fmt.Sprintf("%d(already)", cur)
			}
			if !explicit && cur < target {
				return fmt.Sprintf("%d(kept)", cur)
			}
		}
	}

	if err := os.WriteFile(procPath, []byte(fmt.Sprintf("%d\n", target)), 0o644); err != nil {
		log.Printf("Warning: failed to set %s to %d (%v); continuing with existing oom_score_adj", procPath, target, err)
		return fmt.Sprintf("unchanged(err:%v)", err)
	}
	return fmt.Sprintf("%d", target)
}
