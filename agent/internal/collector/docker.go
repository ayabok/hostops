package collector

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultDockerSocketPath   = "/var/run/docker.sock"
	dockerSummaryCacheTTL     = 10 * time.Second
	dockerMaxStatsContainers  = 64
	dockerStatsWorkers        = 6
	dockerMaxChangesReturned  = 200
	dockerMaxLogBytes         = 32 * 1024
	dockerMaxWatchContainers  = 32
	dockerAPIResponseMaxBytes = 8 * 1024 * 1024
)

var validContainerIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

var sensitiveEnvSubstrings = []string{
	"PASS",
	"PWD",
	"SECRET",
	"TOKEN",
	"KEY",
	"AUTH",
	"CREDENTIAL",
	"PRIVATE",
	"DSN",
	"DATABASE_URL",
	"CONNECTION_STRING",
	"SIGNATURE",
}

type DockerTelemetrySummary struct {
	Running             bool   `json:"running"`
	ServerVersion       string `json:"server_version,omitempty"`
	ContainersTotal     int    `json:"containers_total"`
	ContainersRunning   int    `json:"containers_running"`
	ContainersPaused    int    `json:"containers_paused"`
	ContainersStopped   int    `json:"containers_stopped"`
	ContainersUnhealthy int    `json:"containers_unhealthy"`
}

type DockerEngineInfo struct {
	ServerVersion     string `json:"server_version"`
	APIVersion        string `json:"api_version,omitempty"`
	OperatingSystem   string `json:"operating_system,omitempty"`
	Architecture      string `json:"architecture,omitempty"`
	StorageDriver     string `json:"storage_driver,omitempty"`
	Containers        int    `json:"containers"`
	ContainersRunning int    `json:"containers_running"`
	ContainersPaused  int    `json:"containers_paused"`
	ContainersStopped int    `json:"containers_stopped"`
	Images            int    `json:"images"`
}

type DockerPortInfo struct {
	IP          string `json:"ip,omitempty"`
	PrivatePort int    `json:"private_port"`
	PublicPort  int    `json:"public_port,omitempty"`
	Type        string `json:"type"`
}

type DockerNetworkInfo struct {
	Name       string `json:"name"`
	IPAddress  string `json:"ip_address,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
	MacAddress string `json:"mac_address,omitempty"`
}

type DockerMountInfo struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Mode        string `json:"mode,omitempty"`
	RW          bool   `json:"rw"`
}

type DockerFSChange struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // modified | added | deleted
}

type DockerEnvVar struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Masked bool   `json:"masked"`
}

type DockerHealthLogEntry struct {
	Start    string `json:"start"`
	End      string `json:"end"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

type DockerFileIOStats struct {
	RChar      uint64 `json:"rchar"`
	WChar      uint64 `json:"wchar"`
	SyscR      uint64 `json:"syscr"`
	SyscW      uint64 `json:"syscw"`
	ReadBytes  uint64 `json:"read_bytes"`
	WriteBytes uint64 `json:"write_bytes"`
	OpenFDs    int    `json:"open_fds"`
}

type DockerContainerInfo struct {
	ID              string           `json:"id"`
	ShortID         string           `json:"short_id"`
	Name            string           `json:"name"`
	Image           string           `json:"image"`
	Command         string           `json:"command,omitempty"`
	Created         int64            `json:"created"`
	State           string           `json:"state"`
	Status          string           `json:"status"`
	Health          string           `json:"health,omitempty"`
	ComposeProject  string           `json:"compose_project,omitempty"`
	ComposeService  string           `json:"compose_service,omitempty"`
	Ports           []DockerPortInfo `json:"ports"`
	Networks        []string         `json:"networks"`
	MountsCount     int              `json:"mounts_count"`
	CPUPercent      float64          `json:"cpu_percent"`
	MemUsageBytes   uint64           `json:"mem_usage_bytes"`
	MemLimitBytes   uint64           `json:"mem_limit_bytes"`
	MemPercent      float64          `json:"mem_percent"`
	NetRxBytes      uint64           `json:"net_rx_bytes"`
	NetTxBytes      uint64           `json:"net_tx_bytes"`
	BlockReadBytes  uint64           `json:"block_read_bytes"`
	BlockWriteBytes uint64           `json:"block_write_bytes"`
	BlockReadBps    float64          `json:"block_read_bps"`
	BlockWriteBps   float64          `json:"block_write_bps"`
	PIDs            uint64           `json:"pids"`
	StatsAvailable  bool             `json:"stats_available"`
}

type DockerSnapshot struct {
	Available   bool                  `json:"available"`
	Reason      string                `json:"reason,omitempty"`
	CollectedAt time.Time             `json:"collected_at"`
	Info        *DockerEngineInfo     `json:"info,omitempty"`
	Containers  []DockerContainerInfo `json:"containers"`
}

type DockerContainerDetail struct {
	ID                  string                 `json:"id"`
	ShortID             string                 `json:"short_id"`
	Name                string                 `json:"name"`
	Image               string                 `json:"image"`
	Created             string                 `json:"created"`
	Platform            string                 `json:"platform,omitempty"`
	RestartCount        int                    `json:"restart_count"`
	RestartPolicy       string                 `json:"restart_policy,omitempty"`
	PID                 int                    `json:"pid"`
	State               string                 `json:"state"`
	Status              string                 `json:"status"`
	Running             bool                   `json:"running"`
	Paused              bool                   `json:"paused"`
	Restarting          bool                   `json:"restarting"`
	OOMKilled           bool                   `json:"oom_killed"`
	Dead                bool                   `json:"dead"`
	ExitCode            int                    `json:"exit_code"`
	Error               string                 `json:"error,omitempty"`
	StartedAt           string                 `json:"started_at,omitempty"`
	FinishedAt          string                 `json:"finished_at,omitempty"`
	HealthStatus        string                 `json:"health_status,omitempty"`
	HealthFailingStreak int                    `json:"health_failing_streak,omitempty"`
	HealthLog           []DockerHealthLogEntry `json:"health_log,omitempty"`
	CPUPercent          float64                `json:"cpu_percent"`
	MemUsageBytes       uint64                 `json:"mem_usage_bytes"`
	MemLimitBytes       uint64                 `json:"mem_limit_bytes"`
	MemPercent          float64                `json:"mem_percent"`
	NetRxBytes          uint64                 `json:"net_rx_bytes"`
	NetTxBytes          uint64                 `json:"net_tx_bytes"`
	BlockReadBytes      uint64                 `json:"block_read_bytes"`
	BlockWriteBytes     uint64                 `json:"block_write_bytes"`
	BlockReadBps        float64                `json:"block_read_bps"`
	BlockWriteBps       float64                `json:"block_write_bps"`
	PIDs                uint64                 `json:"pids"`
	StatsAvailable      bool                   `json:"stats_available"`
	MemoryConfigBytes   int64                  `json:"memory_config_bytes,omitempty"`
	NanoCPUs            int64                  `json:"nano_cpus,omitempty"`
	CPUShares           int64                  `json:"cpu_shares,omitempty"`
	FileIO              *DockerFileIOStats     `json:"file_io,omitempty"`
	ReadonlyRootfs      bool                   `json:"readonly_rootfs"`
	Mounts              []DockerMountInfo      `json:"mounts"`
	FSChangesTotal      int                    `json:"fs_changes_total"`
	FSChanges           []DockerFSChange       `json:"fs_changes"`
	NetworkMode         string                 `json:"network_mode,omitempty"`
	Networks            []DockerNetworkInfo    `json:"networks"`
	PortBindings        []DockerPortInfo       `json:"port_bindings"`
	Entrypoint          []string               `json:"entrypoint,omitempty"`
	Cmd                 []string               `json:"cmd,omitempty"`
	WorkingDir          string                 `json:"working_dir,omitempty"`
	User                string                 `json:"user,omitempty"`
	Labels              map[string]string      `json:"labels,omitempty"`
	Env                 []DockerEnvVar         `json:"env"`
	RecentLogs          string                 `json:"recent_logs,omitempty"`
}

type DockerBindMount struct {
	Source      string
	Destination string
}

type DockerWatchTarget struct {
	ID         string
	ShortID    string
	Name       string
	UpperDir   string
	MergedDir  string
	BindMounts []DockerBindMount
}

type DockerSBOMTarget struct {
	ID         string
	ShortID    string
	Name       string
	Image      string
	PID        int
	Running    bool
	MergedDir  string
	WorkingDir string
}

type blkIOSample struct {
	readBytes  uint64
	writeBytes uint64
	at         time.Time
}

type DockerCollector struct {
	socketPath string
	client     *http.Client

	summaryMu     sync.Mutex
	cachedSummary *DockerTelemetrySummary
	cachedAt      time.Time

	prevBlkMu sync.Mutex
	prevBlkIO map[string]blkIOSample
}

func ResolveDockerSocketPath(explicit string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return strings.TrimPrefix(p, "unix://")
	}
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
		p := strings.TrimSpace(strings.TrimPrefix(dh, "unix://"))
		if p != "" {
			return p
		}
	}
	return defaultDockerSocketPath
}

func NewDockerCollector(socketPath string) *DockerCollector {
	resolved := ResolveDockerSocketPath(socketPath)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", resolved)
		},
		DisableKeepAlives: false,
		MaxIdleConns:      8,
		IdleConnTimeout:   30 * time.Second,
	}
	return &DockerCollector{
		socketPath: resolved,
		client: &http.Client{
			Transport: tr,
			Timeout:   8 * time.Second,
		},
		prevBlkIO: make(map[string]blkIOSample),
	}
}

func ValidateContainerID(id string) bool {
	return validContainerIDRe.MatchString(id)
}

func (c *DockerCollector) socketAccessible() error {
	fi, err := os.Stat(c.socketPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a unix socket", c.socketPath)
	}
	return nil
}

func (c *DockerCollector) doGet(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, dockerAPIResponseMaxBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func (c *DockerCollector) doGetJSON(ctx context.Context, path string, out any) (int, error) {
	body, status, err := c.doGet(ctx, path)
	if err != nil {
		return status, err
	}
	if status >= 400 {
		return status, fmt.Errorf("docker API %s returned HTTP %d: %s", path, status, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return status, fmt.Errorf("decode docker response %s: %w", path, err)
	}
	return status, nil
}

// Summary returns a lightweight Docker telemetry summary cached for 10 seconds, or nil when Docker is not running.
func (c *DockerCollector) Summary(ctx context.Context) *DockerTelemetrySummary {
	if c == nil {
		return nil
	}
	if err := c.socketAccessible(); err != nil {
		c.summaryMu.Lock()
		c.cachedSummary = nil
		c.cachedAt = time.Time{}
		c.summaryMu.Unlock()
		return nil
	}

	c.summaryMu.Lock()
	if c.cachedSummary != nil && time.Since(c.cachedAt) < dockerSummaryCacheTTL {
		cp := *c.cachedSummary
		c.summaryMu.Unlock()
		return &cp
	}
	c.summaryMu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	var info dockerInfoResp
	if _, err := c.doGetJSON(reqCtx, "/info", &info); err != nil {
		c.summaryMu.Lock()
		c.cachedSummary = nil
		c.cachedAt = time.Time{}
		c.summaryMu.Unlock()
		return nil
	}

	var containers []dockerListContainer
	if _, err := c.doGetJSON(reqCtx, "/containers/json?all=true", &containers); err != nil {
		// Fall back to /info counts if container list fails briefly
		sum := &DockerTelemetrySummary{
			Running:           true,
			ServerVersion:     info.ServerVersion,
			ContainersTotal:   info.Containers,
			ContainersRunning: info.ContainersRunning,
			ContainersPaused:  info.ContainersPaused,
			ContainersStopped: info.ContainersStopped,
		}
		c.summaryMu.Lock()
		c.cachedSummary = sum
		c.cachedAt = time.Now()
		cp := *sum
		c.summaryMu.Unlock()
		return &cp
	}

	running, paused, stopped, unhealthy := 0, 0, 0, 0
	for _, ct := range containers {
		switch strings.ToLower(ct.State) {
		case "running":
			running++
		case "paused":
			paused++
		default:
			stopped++
		}
		if extractHealthFromStatus(ct.Status) == "unhealthy" {
			unhealthy++
		}
	}

	sum := &DockerTelemetrySummary{
		Running:             true,
		ServerVersion:       info.ServerVersion,
		ContainersTotal:     len(containers),
		ContainersRunning:   running,
		ContainersPaused:    paused,
		ContainersStopped:   stopped,
		ContainersUnhealthy: unhealthy,
	}

	c.summaryMu.Lock()
	c.cachedSummary = sum
	c.cachedAt = time.Now()
	cp := *sum
	c.summaryMu.Unlock()
	return &cp
}

func (c *DockerCollector) Collect(ctx context.Context) DockerSnapshot {
	now := time.Now().UTC()
	snap := DockerSnapshot{
		CollectedAt: now,
		Containers:  []DockerContainerInfo{},
	}
	if c == nil {
		snap.Reason = "docker collector uninitialized"
		return snap
	}
	if err := c.socketAccessible(); err != nil {
		snap.Reason = fmt.Sprintf("docker socket unavailable (%s): %v", c.socketPath, err)
		return snap
	}

	infoCtx, infoCancel := context.WithTimeout(ctx, 4*time.Second)
	defer infoCancel()

	var info dockerInfoResp
	if _, err := c.doGetJSON(infoCtx, "/info", &info); err != nil {
		snap.Reason = err.Error()
		return snap
	}

	var rawList []dockerListContainer
	if _, err := c.doGetJSON(infoCtx, "/containers/json?all=true", &rawList); err != nil {
		snap.Reason = err.Error()
		return snap
	}

	snap.Available = true
	snap.Info = &DockerEngineInfo{
		ServerVersion:     info.ServerVersion,
		APIVersion:        info.APIVersion,
		OperatingSystem:   info.OperatingSystem,
		Architecture:      info.Architecture,
		StorageDriver:     info.Driver,
		Containers:        info.Containers,
		ContainersRunning: info.ContainersRunning,
		ContainersPaused:  info.ContainersPaused,
		ContainersStopped: info.ContainersStopped,
		Images:            info.Images,
	}

	containers := make([]DockerContainerInfo, 0, len(rawList))
	runningIdx := make([]int, 0, len(rawList))
	activeIDs := make(map[string]struct{}, len(rawList))

	for _, raw := range rawList {
		activeIDs[raw.Id] = struct{}{}
		name := cleanContainerNames(raw.Names, raw.Id)
		shortID := raw.Id
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		ports := make([]DockerPortInfo, 0, len(raw.Ports))
		for _, p := range raw.Ports {
			ports = append(ports, DockerPortInfo{
				IP:          p.IP,
				PrivatePort: p.PrivatePort,
				PublicPort:  p.PublicPort,
				Type:        p.Type,
			})
		}
		nets := make([]string, 0, len(raw.NetworkSettings.Networks))
		for n := range raw.NetworkSettings.Networks {
			nets = append(nets, n)
		}
		sort.Strings(nets)

		ci := DockerContainerInfo{
			ID:             raw.Id,
			ShortID:        shortID,
			Name:           name,
			Image:          raw.Image,
			Command:        raw.Command,
			Created:        raw.Created,
			State:          strings.ToLower(raw.State),
			Status:         raw.Status,
			Health:         extractHealthFromStatus(raw.Status),
			ComposeProject: raw.Labels["com.docker.compose.project"],
			ComposeService: raw.Labels["com.docker.compose.service"],
			Ports:          ports,
			Networks:       nets,
			MountsCount:    len(raw.Mounts),
		}
		idx := len(containers)
		containers = append(containers, ci)
		if ci.State == "running" && len(runningIdx) < dockerMaxStatsContainers {
			runningIdx = append(runningIdx, idx)
		}
	}

	if len(runningIdx) > 0 {
		statsCtx, statsCancel := context.WithTimeout(ctx, 5*time.Second)
		defer statsCancel()

		jobs := make(chan int, len(runningIdx))
		for _, idx := range runningIdx {
			jobs <- idx
		}
		close(jobs)

		workers := dockerStatsWorkers
		if len(runningIdx) < workers {
			workers = len(runningIdx)
		}
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					cid := containers[idx].ID
					var st dockerStatsResp
					if _, err := c.doGetJSON(statsCtx, "/containers/"+url.PathEscape(cid)+"/stats?stream=false", &st); err != nil {
						continue
					}
					computed := ComputeContainerStats(&st)
					rBps, wBps := c.computeBlockIOBps(cid, computed.BlockReadBytes, computed.BlockWriteBytes, now)
					containers[idx].CPUPercent = computed.CPUPercent
					containers[idx].MemUsageBytes = computed.MemUsageBytes
					containers[idx].MemLimitBytes = computed.MemLimitBytes
					containers[idx].MemPercent = computed.MemPercent
					containers[idx].NetRxBytes = computed.NetRxBytes
					containers[idx].NetTxBytes = computed.NetTxBytes
					containers[idx].BlockReadBytes = computed.BlockReadBytes
					containers[idx].BlockWriteBytes = computed.BlockWriteBytes
					containers[idx].BlockReadBps = rBps
					containers[idx].BlockWriteBps = wBps
					containers[idx].PIDs = computed.PIDs
					containers[idx].StatsAvailable = true
				}
			}()
		}
		wg.Wait()
	}

	c.pruneBlkIO(activeIDs)

	sort.Slice(containers, func(i, j int) bool {
		ri := containers[i].State == "running"
		rj := containers[j].State == "running"
		if ri != rj {
			return ri
		}
		return containers[i].Name < containers[j].Name
	})

	snap.Containers = containers
	return snap
}

func (c *DockerCollector) InspectContainer(ctx context.Context, id string, includeLogs bool, tail int) (*DockerContainerDetail, int, error) {
	if !ValidateContainerID(id) {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid container id %q", id)
	}
	if err := c.socketAccessible(); err != nil {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("docker unavailable: %w", err)
	}

	inspCtx, inspCancel := context.WithTimeout(ctx, 5*time.Second)
	defer inspCancel()

	var insp dockerInspectResp
	status, err := c.doGetJSON(inspCtx, "/containers/"+url.PathEscape(id)+"/json", &insp)
	if err != nil {
		if status == http.StatusNotFound {
			return nil, http.StatusNotFound, fmt.Errorf("container %q not found", id)
		}
		if status >= 400 {
			return nil, status, err
		}
		return nil, http.StatusBadGateway, err
	}

	shortID := insp.Id
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	name := strings.TrimPrefix(insp.Name, "/")
	if name == "" {
		name = shortID
	}

	detail := &DockerContainerDetail{
		ID:                insp.Id,
		ShortID:           shortID,
		Name:              name,
		Image:             insp.Config.Image,
		Created:           insp.Created,
		Platform:          insp.Platform,
		RestartCount:      insp.RestartCount,
		RestartPolicy:     insp.HostConfig.RestartPolicy.Name,
		PID:               insp.State.Pid,
		State:             strings.ToLower(insp.State.Status),
		Status:            insp.State.Status,
		Running:           insp.State.Running,
		Paused:            insp.State.Paused,
		Restarting:        insp.State.Restarting,
		OOMKilled:         insp.State.OOMKilled,
		Dead:              insp.State.Dead,
		ExitCode:          insp.State.ExitCode,
		Error:             insp.State.Error,
		StartedAt:         insp.State.StartedAt,
		FinishedAt:        insp.State.FinishedAt,
		MemoryConfigBytes: insp.HostConfig.Memory,
		NanoCPUs:          insp.HostConfig.NanoCPUs,
		CPUShares:         insp.HostConfig.CPUShares,
		ReadonlyRootfs:    insp.HostConfig.ReadonlyRootfs,
		NetworkMode:       insp.HostConfig.NetworkMode,
		Entrypoint:        insp.Config.Entrypoint,
		Cmd:               insp.Config.Cmd,
		WorkingDir:        insp.Config.WorkingDir,
		User:              insp.Config.User,
		Labels:            insp.Config.Labels,
		Mounts:            []DockerMountInfo{},
		FSChanges:         []DockerFSChange{},
		Networks:          []DockerNetworkInfo{},
		PortBindings:      []DockerPortInfo{},
		Env:               MaskEnvList(insp.Config.Env),
	}

	if insp.State.Health != nil {
		detail.HealthStatus = strings.ToLower(insp.State.Health.Status)
		detail.HealthFailingStreak = insp.State.Health.FailingStreak
		for _, hl := range insp.State.Health.Log {
			detail.HealthLog = append(detail.HealthLog, DockerHealthLogEntry{
				Start:    hl.Start,
				End:      hl.End,
				ExitCode: hl.ExitCode,
				Output:   strings.TrimSpace(hl.Output),
			})
		}
		if len(detail.HealthLog) > 10 {
			detail.HealthLog = detail.HealthLog[len(detail.HealthLog)-10:]
		}
	}

	for _, m := range insp.Mounts {
		detail.Mounts = append(detail.Mounts, DockerMountInfo{
			Type:        m.Type,
			Source:      m.Source,
			Destination: m.Destination,
			Mode:        m.Mode,
			RW:          m.RW,
		})
	}

	for netName, nw := range insp.NetworkSettings.Networks {
		detail.Networks = append(detail.Networks, DockerNetworkInfo{
			Name:       netName,
			IPAddress:  nw.IPAddress,
			Gateway:    nw.Gateway,
			MacAddress: nw.MacAddress,
		})
	}
	sort.Slice(detail.Networks, func(i, j int) bool {
		return detail.Networks[i].Name < detail.Networks[j].Name
	})

	for portProto, bindings := range insp.NetworkSettings.Ports {
		privPort, proto := parsePortProto(portProto)
		if len(bindings) == 0 {
			detail.PortBindings = append(detail.PortBindings, DockerPortInfo{
				PrivatePort: privPort,
				Type:        proto,
			})
			continue
		}
		for _, b := range bindings {
			pubPort, _ := strconv.Atoi(b.HostPort)
			detail.PortBindings = append(detail.PortBindings, DockerPortInfo{
				IP:          b.HostIP,
				PrivatePort: privPort,
				PublicPort:  pubPort,
				Type:        proto,
			})
		}
	}
	sort.Slice(detail.PortBindings, func(i, j int) bool {
		if detail.PortBindings[i].PrivatePort != detail.PortBindings[j].PrivatePort {
			return detail.PortBindings[i].PrivatePort < detail.PortBindings[j].PrivatePort
		}
		return detail.PortBindings[i].PublicPort < detail.PortBindings[j].PublicPort
	})

	if insp.State.Running {
		stCtx, stCancel := context.WithTimeout(ctx, 3*time.Second)
		var st dockerStatsResp
		if _, err := c.doGetJSON(stCtx, "/containers/"+url.PathEscape(insp.Id)+"/stats?stream=false", &st); err == nil {
			computed := ComputeContainerStats(&st)
			now := time.Now().UTC()
			rBps, wBps := c.computeBlockIOBps(insp.Id, computed.BlockReadBytes, computed.BlockWriteBytes, now)
			detail.CPUPercent = computed.CPUPercent
			detail.MemUsageBytes = computed.MemUsageBytes
			detail.MemLimitBytes = computed.MemLimitBytes
			detail.MemPercent = computed.MemPercent
			detail.NetRxBytes = computed.NetRxBytes
			detail.NetTxBytes = computed.NetTxBytes
			detail.BlockReadBytes = computed.BlockReadBytes
			detail.BlockWriteBytes = computed.BlockWriteBytes
			detail.BlockReadBps = rBps
			detail.BlockWriteBps = wBps
			detail.PIDs = computed.PIDs
			detail.StatsAvailable = true
		}
		stCancel()

		if insp.State.Pid > 0 {
			if fio, ok := readDockerProcessFileIO(insp.State.Pid); ok {
				detail.FileIO = &fio
			}
		}
	}

	chgCtx, chgCancel := context.WithTimeout(ctx, 3*time.Second)
	var changes []dockerChangeItem
	if _, err := c.doGetJSON(chgCtx, "/containers/"+url.PathEscape(insp.Id)+"/changes", &changes); err == nil {
		detail.FSChangesTotal = len(changes)
		limit := len(changes)
		if limit > dockerMaxChangesReturned {
			limit = dockerMaxChangesReturned
		}
		for _, ch := range changes[:limit] {
			detail.FSChanges = append(detail.FSChanges, DockerFSChange{
				Path: ch.Path,
				Kind: dockerChangeKindString(ch.Kind),
			})
		}
	}
	chgCancel()

	if includeLogs {
		if tail <= 0 {
			tail = 100
		} else if tail > 500 {
			tail = 500
		}
		logCtx, logCancel := context.WithTimeout(ctx, 3*time.Second)
		rawLog, logStatus, logErr := c.doGet(
			logCtx,
			fmt.Sprintf("/containers/%s/logs?stdout=true&stderr=true&timestamps=true&tail=%d", url.PathEscape(insp.Id), tail),
		)
		logCancel()
		if logErr == nil && logStatus < 400 {
			detail.RecentLogs = DecodeDockerLogStream(rawLog, insp.Config.Tty, dockerMaxLogBytes)
		}
	}

	return detail, http.StatusOK, nil
}

// ListWatchTargets enumerates running containers' bind mounts and overlay directories for FileAuditWatcher.
func (c *DockerCollector) ListWatchTargets(ctx context.Context) []DockerWatchTarget {
	if c == nil || c.socketAccessible() != nil {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	var rawList []dockerListContainer
	if _, err := c.doGetJSON(reqCtx, "/containers/json", &rawList); err != nil {
		return nil
	}
	if len(rawList) > dockerMaxWatchContainers {
		rawList = rawList[:dockerMaxWatchContainers]
	}

	targets := make([]DockerWatchTarget, 0, len(rawList))
	for _, ct := range rawList {
		var insp dockerInspectResp
		if _, err := c.doGetJSON(reqCtx, "/containers/"+url.PathEscape(ct.Id)+"/json", &insp); err != nil {
			continue
		}
		shortID := insp.Id
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := strings.TrimPrefix(insp.Name, "/")
		if name == "" {
			name = shortID
		}
		var binds []DockerBindMount
		for _, m := range insp.Mounts {
			if m.Type == "bind" && m.Source != "" && m.Destination != "" {
				binds = append(binds, DockerBindMount{
					Source:      filepath.Clean(m.Source),
					Destination: filepath.Clean(m.Destination),
				})
			}
		}
		targets = append(targets, DockerWatchTarget{
			ID:         insp.Id,
			ShortID:    shortID,
			Name:       name,
			UpperDir:   insp.GraphDriver.Data["UpperDir"],
			MergedDir:  insp.GraphDriver.Data["MergedDir"],
			BindMounts: binds,
		})
	}
	return targets
}

// ListSBOMTargets enumerates running containers with PID, rootfs MergedDir, and WorkingDir for SBOM scanning.
func (c *DockerCollector) ListSBOMTargets(ctx context.Context, maxContainers int) []DockerSBOMTarget {
	if c == nil || c.socketAccessible() != nil {
		return nil
	}
	if maxContainers <= 0 {
		maxContainers = dockerMaxWatchContainers
	} else if maxContainers > 128 {
		maxContainers = 128
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var rawList []dockerListContainer
	if _, err := c.doGetJSON(reqCtx, "/containers/json", &rawList); err != nil {
		return nil
	}

	sort.Slice(rawList, func(i, j int) bool {
		ni := cleanContainerNames(rawList[i].Names, rawList[i].Id)
		nj := cleanContainerNames(rawList[j].Names, rawList[j].Id)
		if ni != nj {
			return ni < nj
		}
		return rawList[i].Id < rawList[j].Id
	})
	if len(rawList) > maxContainers {
		rawList = rawList[:maxContainers]
	}

	targets := make([]DockerSBOMTarget, 0, len(rawList))
	for _, ct := range rawList {
		var insp dockerInspectResp
		if _, err := c.doGetJSON(reqCtx, "/containers/"+url.PathEscape(ct.Id)+"/json", &insp); err != nil {
			continue
		}
		if !insp.State.Running {
			continue
		}
		shortID := insp.Id
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := strings.TrimPrefix(insp.Name, "/")
		if name == "" {
			name = cleanContainerNames(ct.Names, insp.Id)
		}
		image := strings.TrimSpace(insp.Config.Image)
		if image == "" {
			image = strings.TrimSpace(ct.Image)
		}
		targets = append(targets, DockerSBOMTarget{
			ID:         insp.Id,
			ShortID:    shortID,
			Name:       name,
			Image:      image,
			PID:        insp.State.Pid,
			Running:    insp.State.Running,
			MergedDir:  insp.GraphDriver.Data["MergedDir"],
			WorkingDir: insp.Config.WorkingDir,
		})
	}
	return targets
}

func (c *DockerCollector) computeBlockIOBps(id string, readBytes, writeBytes uint64, now time.Time) (float64, float64) {
	c.prevBlkMu.Lock()
	defer c.prevBlkMu.Unlock()
	prev, ok := c.prevBlkIO[id]
	c.prevBlkIO[id] = blkIOSample{
		readBytes:  readBytes,
		writeBytes: writeBytes,
		at:         now,
	}
	if !ok {
		return 0, 0
	}
	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 {
		return 0, 0
	}
	var rBps, wBps float64
	if readBytes >= prev.readBytes {
		rBps = float64(readBytes-prev.readBytes) / dt
	}
	if writeBytes >= prev.writeBytes {
		wBps = float64(writeBytes-prev.writeBytes) / dt
	}
	return rBps, wBps
}

func (c *DockerCollector) pruneBlkIO(active map[string]struct{}) {
	c.prevBlkMu.Lock()
	defer c.prevBlkMu.Unlock()
	for id := range c.prevBlkIO {
		if _, ok := active[id]; !ok {
			delete(c.prevBlkIO, id)
		}
	}
}

type ComputedStats struct {
	CPUPercent      float64
	MemUsageBytes   uint64
	MemLimitBytes   uint64
	MemPercent      float64
	NetRxBytes      uint64
	NetTxBytes      uint64
	BlockReadBytes  uint64
	BlockWriteBytes uint64
	PIDs            uint64
}

func ComputeContainerStats(st *dockerStatsResp) ComputedStats {
	var out ComputedStats
	if st == nil {
		return out
	}

	cpuDelta := float64(0)
	if st.CPUStats.CPUUsage.TotalUsage >= st.PreCPUStats.CPUUsage.TotalUsage {
		cpuDelta = float64(st.CPUStats.CPUUsage.TotalUsage - st.PreCPUStats.CPUUsage.TotalUsage)
	}
	sysDelta := float64(0)
	if st.CPUStats.SystemCPUUsage >= st.PreCPUStats.SystemCPUUsage {
		sysDelta = float64(st.CPUStats.SystemCPUUsage - st.PreCPUStats.SystemCPUUsage)
	}
	onlineCPUs := st.CPUStats.OnlineCPUs
	if onlineCPUs == 0 {
		onlineCPUs = uint64(len(st.CPUStats.CPUUsage.PercpuUsage))
	}
	if onlineCPUs == 0 {
		onlineCPUs = 1
	}
	if cpuDelta > 0 && sysDelta > 0 {
		out.CPUPercent = (cpuDelta / sysDelta) * float64(onlineCPUs) * 100.0
	}

	cache := st.MemoryStats.Stats["inactive_file"]
	if cache == 0 {
		cache = st.MemoryStats.Stats["cache"]
	}
	if st.MemoryStats.Usage > cache {
		out.MemUsageBytes = st.MemoryStats.Usage - cache
	} else {
		out.MemUsageBytes = st.MemoryStats.Usage
	}
	out.MemLimitBytes = st.MemoryStats.Limit
	if out.MemLimitBytes > 0 {
		out.MemPercent = (float64(out.MemUsageBytes) / float64(out.MemLimitBytes)) * 100.0
	}

	for _, nw := range st.Networks {
		out.NetRxBytes += nw.RxBytes
		out.NetTxBytes += nw.TxBytes
	}

	for _, bio := range st.BlkioStats.IoServiceBytesRecursive {
		switch strings.ToLower(bio.Op) {
		case "read":
			out.BlockReadBytes += bio.Value
		case "write":
			out.BlockWriteBytes += bio.Value
		}
	}

	out.PIDs = st.PidsStats.Current
	return out
}

func MaskEnvList(raw []string) []DockerEnvVar {
	out := make([]DockerEnvVar, 0, len(raw))
	for _, entry := range raw {
		idx := strings.IndexByte(entry, '=')
		var key, val string
		if idx < 0 {
			key = entry
		} else {
			key = entry[:idx]
			val = entry[idx+1:]
		}
		masked := isSensitiveEnvKey(key)
		if masked && val != "" {
			val = "***"
		}
		out = append(out, DockerEnvVar{
			Key:    key,
			Value:  val,
			Masked: masked,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out
}

func isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, sub := range sensitiveEnvSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}

// DecodeDockerLogStream strips Docker's 8-byte multiplexed stdout/stderr frame headers when tty is false.
func DecodeDockerLogStream(raw []byte, tty bool, maxBytes int) string {
	if len(raw) == 0 {
		return ""
	}
	var text string
	if tty {
		text = string(raw)
	} else {
		var b strings.Builder
		pos := 0
		demuxed := false
		for pos+8 <= len(raw) {
			streamType := raw[pos]
			if (streamType == 1 || streamType == 2 || streamType == 0) && raw[pos+1] == 0 && raw[pos+2] == 0 && raw[pos+3] == 0 {
				frameLen := int(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
				pos += 8
				if frameLen < 0 || pos+frameLen > len(raw) {
					frameLen = len(raw) - pos
				}
				b.Write(raw[pos : pos+frameLen])
				pos += frameLen
				demuxed = true
			} else {
				break
			}
		}
		if demuxed {
			if pos < len(raw) {
				b.Write(raw[pos:])
			}
			text = b.String()
		} else {
			text = string(raw)
		}
	}
	if maxBytes > 0 && len(text) > maxBytes {
		text = text[len(text)-maxBytes:]
	}
	return text
}

func readDockerProcessFileIO(pid int) (DockerFileIOStats, bool) {
	if pid <= 0 {
		return DockerFileIOStats{}, false
	}
	ioPath := filepath.Join("/proc", strconv.Itoa(pid), "io")
	data, err := os.ReadFile(ioPath)
	if err != nil {
		return DockerFileIOStats{}, false
	}
	st, ok := ParseProcIOFull(string(data))
	if !ok {
		return DockerFileIOStats{}, false
	}
	if fds, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "fd")); err == nil {
		st.OpenFDs = len(fds)
	}
	return st, true
}

func ParseProcIOFull(content string) (DockerFileIOStats, bool) {
	var out DockerFileIOStats
	found := false
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil {
			continue
		}
		found = true
		switch key {
		case "rchar":
			out.RChar = val
		case "wchar":
			out.WChar = val
		case "syscr":
			out.SyscR = val
		case "syscw":
			out.SyscW = val
		case "read_bytes":
			out.ReadBytes = val
		case "write_bytes":
			out.WriteBytes = val
		}
	}
	return out, found
}

func extractHealthFromStatus(status string) string {
	low := strings.ToLower(status)
	switch {
	case strings.Contains(low, "(unhealthy)"):
		return "unhealthy"
	case strings.Contains(low, "(healthy)"):
		return "healthy"
	case strings.Contains(low, "(health: starting)"):
		return "starting"
	default:
		return ""
	}
}

func cleanContainerNames(names []string, id string) string {
	if len(names) > 0 && names[0] != "" {
		return strings.TrimPrefix(names[0], "/")
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func parsePortProto(raw string) (int, string) {
	parts := strings.SplitN(raw, "/", 2)
	p, _ := strconv.Atoi(parts[0])
	proto := "tcp"
	if len(parts) == 2 && parts[1] != "" {
		proto = parts[1]
	}
	return p, proto
}

func dockerChangeKindString(kind int) string {
	switch kind {
	case 0:
		return "modified"
	case 1:
		return "added"
	case 2:
		return "deleted"
	default:
		return fmt.Sprintf("unknown(%d)", kind)
	}
}

// Raw Docker Engine API structs
type dockerInfoResp struct {
	ServerVersion     string `json:"ServerVersion"`
	APIVersion        string `json:"ApiVersion"`
	OperatingSystem   string `json:"OperatingSystem"`
	Architecture      string `json:"Architecture"`
	Driver            string `json:"Driver"`
	Containers        int    `json:"Containers"`
	ContainersRunning int    `json:"ContainersRunning"`
	ContainersPaused  int    `json:"ContainersPaused"`
	ContainersStopped int    `json:"ContainersStopped"`
	Images            int    `json:"Images"`
}

type dockerListContainer struct {
	Id      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	Command string            `json:"Command"`
	Created int64             `json:"Created"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
	Ports   []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	NetworkSettings struct {
		Networks map[string]any `json:"Networks"`
	} `json:"NetworkSettings"`
	Mounts []any `json:"Mounts"`
}

type dockerStatsResp struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage  uint64   `json:"total_usage"`
			PercpuUsage []uint64 `json:"percpu_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     uint64 `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	Networks map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	} `json:"networks"`
	BlkioStats struct {
		IoServiceBytesRecursive []struct {
			Op    string `json:"op"`
			Value uint64 `json:"value"`
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
	PidsStats struct {
		Current uint64 `json:"current"`
	} `json:"pids_stats"`
}

type dockerInspectResp struct {
	Id           string `json:"Id"`
	Name         string `json:"Name"`
	Created      string `json:"Created"`
	Platform     string `json:"Platform"`
	RestartCount int    `json:"RestartCount"`
	State        struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		Paused     bool   `json:"Paused"`
		Restarting bool   `json:"Restarting"`
		OOMKilled  bool   `json:"OOMKilled"`
		Dead       bool   `json:"Dead"`
		Pid        int    `json:"Pid"`
		ExitCode   int    `json:"ExitCode"`
		Error      string `json:"Error"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		Health     *struct {
			Status        string `json:"Status"`
			FailingStreak int    `json:"FailingStreak"`
			Log           []struct {
				Start    string `json:"Start"`
				End      string `json:"End"`
				ExitCode int    `json:"ExitCode"`
				Output   string `json:"Output"`
			} `json:"Log"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image      string            `json:"Image"`
		Env        []string          `json:"Env"`
		Cmd        []string          `json:"Cmd"`
		Entrypoint []string          `json:"Entrypoint"`
		WorkingDir string            `json:"WorkingDir"`
		User       string            `json:"User"`
		Labels     map[string]string `json:"Labels"`
		Tty        bool              `json:"Tty"`
	} `json:"Config"`
	HostConfig struct {
		NetworkMode    string `json:"NetworkMode"`
		ReadonlyRootfs bool   `json:"ReadonlyRootfs"`
		Memory         int64  `json:"Memory"`
		NanoCPUs       int64  `json:"NanoCpus"`
		CPUShares      int64  `json:"CpuShares"`
		RestartPolicy  struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	GraphDriver struct {
		Name string            `json:"Name"`
		Data map[string]string `json:"Data"`
	} `json:"GraphDriver"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Mode        string `json:"Mode"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
		Networks map[string]struct {
			IPAddress  string `json:"IPAddress"`
			Gateway    string `json:"Gateway"`
			MacAddress string `json:"MacAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

type dockerChangeItem struct {
	Path string `json:"Path"`
	Kind int    `json:"Kind"`
}
