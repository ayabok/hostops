package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultPVEConfigDir  = "/etc/pve"
	pveSummaryCacheTTL   = 30 * time.Second
	pveSummaryRetryTTL   = 5 * time.Second
	pveNodeInfoCacheTTL  = 5 * time.Minute
	pveSummaryTimeout    = 12 * time.Second
	pveCollectTimeout    = 15 * time.Second
	pveInspectTimeout    = 15 * time.Second
	pveCmdMaxOutputBytes = 8 * 1024 * 1024
)

var (
	pveDiskKeyRe   = regexp.MustCompile(`^(scsi|virtio|ide|sata|efidisk|tpmstate|unused)\d+$|^rootfs$|^mp\d+$`)
	pveNICKeyRe    = regexp.MustCompile(`^net\d+$`)
	pveSensitiveRe = []string{"PASS", "PWD", "SECRET", "TOKEN", "PRIVATE", "CREDENTIAL", "AUTH"}
)

type pveBool bool

func (b *pveBool) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*b = false
		return nil
	}
	if s == "true" {
		*b = true
		return nil
	}
	if s == "false" {
		*b = false
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		unq, err := strconv.Unquote(s)
		if err == nil {
			low := strings.ToLower(strings.TrimSpace(unq))
			*b = low == "1" || low == "true" || low == "yes" || low == "on"
			return nil
		}
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		*b = n != 0
		return nil
	}
	return fmt.Errorf("invalid pveBool %s", s)
}

type pveInt64 int64

func (i *pveInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*i = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		if unq, err := strconv.Unquote(s); err == nil {
			s = strings.TrimSpace(unq)
		}
	}
	if s == "" {
		*i = 0
		return nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*i = pveInt64(n)
		return nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		*i = pveInt64(f)
		return nil
	}
	return fmt.Errorf("invalid pveInt64 %s", s)
}

type pveFloat64 float64

func (f *pveFloat64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		if unq, err := strconv.Unquote(s); err == nil {
			s = strings.TrimSpace(unq)
		}
	}
	if s == "" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	*f = pveFloat64(v)
	return nil
}

type ProxmoxTelemetrySummary struct {
	Available   bool   `json:"available"`
	Node        string `json:"node"`
	PVEVersion  string `json:"pve_version,omitempty"`
	ClusterName string `json:"cluster_name,omitempty"`
	Quorate     *bool  `json:"quorate,omitempty"`
	QEMUTotal   int    `json:"qemu_total"`
	QEMURunning int    `json:"qemu_running"`
	QEMUStopped int    `json:"qemu_stopped"`
	LXCTotal    int    `json:"lxc_total"`
	LXCRunning  int    `json:"lxc_running"`
	LXCStopped  int    `json:"lxc_stopped"`
}

type ProxmoxClusterNode struct {
	Name   string `json:"name"`
	ID     int    `json:"id,omitempty"`
	IP     string `json:"ip,omitempty"`
	Online bool   `json:"online"`
	Local  bool   `json:"local"`
}

type ProxmoxNodeInfo struct {
	NodeName     string               `json:"node_name"`
	PVEVersion   string               `json:"pve_version,omitempty"`
	Release      string               `json:"release,omitempty"`
	ClusterName  string               `json:"cluster_name,omitempty"`
	Quorate      *bool                `json:"quorate,omitempty"`
	ClusterNodes []ProxmoxClusterNode `json:"cluster_nodes,omitempty"`
}

type ProxmoxGuestInfo struct {
	Type           string   `json:"type"` // qemu | lxc
	VMID           int      `json:"vmid"`
	Name           string   `json:"name"`
	Status         string   `json:"status"`
	QMPStatus      string   `json:"qmp_status,omitempty"`
	CPUPercent     float64  `json:"cpu_percent"`
	CPUs           float64  `json:"cpus"`
	MemUsageBytes  uint64   `json:"mem_usage_bytes"`
	MemLimitBytes  uint64   `json:"mem_limit_bytes"`
	MemPercent     float64  `json:"mem_percent"`
	SwapUsageBytes uint64   `json:"swap_usage_bytes,omitempty"`
	SwapLimitBytes uint64   `json:"swap_limit_bytes,omitempty"`
	DiskUsageBytes uint64   `json:"disk_usage_bytes"`
	DiskLimitBytes uint64   `json:"disk_limit_bytes"`
	DiskReadBytes  uint64   `json:"disk_read_bytes"`
	DiskWriteBytes uint64   `json:"disk_write_bytes"`
	DiskReadBps    float64  `json:"disk_read_bps"`
	DiskWriteBps   float64  `json:"disk_write_bps"`
	NetRxBytes     uint64   `json:"net_rx_bytes"`
	NetTxBytes     uint64   `json:"net_tx_bytes"`
	NetRxBps       float64  `json:"net_rx_bps"`
	NetTxBps       float64  `json:"net_tx_bps"`
	UptimeSec      uint64   `json:"uptime_sec"`
	PID            int      `json:"pid,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	Template       bool     `json:"template,omitempty"`
	Lock           string   `json:"lock,omitempty"`
	HAState        string   `json:"ha_state,omitempty"`
}

type ProxmoxStorageInfo struct {
	Storage     string   `json:"storage"`
	Type        string   `json:"type"`
	Active      bool     `json:"active"`
	Enabled     bool     `json:"enabled"`
	Shared      bool     `json:"shared"`
	UsedBytes   uint64   `json:"used_bytes"`
	TotalBytes  uint64   `json:"total_bytes"`
	AvailBytes  uint64   `json:"avail_bytes"`
	UsedPercent float64  `json:"used_percent"`
	Content     []string `json:"content,omitempty"`
}

type ProxmoxSnapshot struct {
	Available   bool                 `json:"available"`
	Reason      string               `json:"reason,omitempty"`
	CollectedAt time.Time            `json:"collected_at"`
	Node        *ProxmoxNodeInfo     `json:"node,omitempty"`
	Guests      []ProxmoxGuestInfo   `json:"guests"`
	Storages    []ProxmoxStorageInfo `json:"storages"`
}

type ProxmoxDiskInfo struct {
	Key      string `json:"key"`
	Storage  string `json:"storage,omitempty"`
	Volume   string `json:"volume"`
	Size     string `json:"size,omitempty"`
	Options  string `json:"options,omitempty"`
	ReadOnly bool   `json:"read_only"`
	Backup   bool   `json:"backup"`
}

type ProxmoxNICInfo struct {
	Key      string `json:"key"`
	Model    string `json:"model,omitempty"`
	Bridge   string `json:"bridge,omitempty"`
	MAC      string `json:"mac,omitempty"`
	VLAN     string `json:"vlan,omitempty"`
	Firewall bool   `json:"firewall"`
	Rate     string `json:"rate,omitempty"`
}

type ProxmoxGuestInterface struct {
	Name   string   `json:"name"`
	HWAddr string   `json:"hw_addr,omitempty"`
	IPs    []string `json:"ips,omitempty"`
}

type ProxmoxSnapshotInfo struct {
	Name        string `json:"name"`
	SnapTime    int64  `json:"snap_time,omitempty"`
	Description string `json:"description,omitempty"`
	VMState     bool   `json:"vm_state,omitempty"`
	Parent      string `json:"parent,omitempty"`
}

type ProxmoxConfigEntry struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Masked bool   `json:"masked,omitempty"`
}

type ProxmoxGuestDetail struct {
	Node           string                  `json:"node"`
	Type           string                  `json:"type"`
	VMID           int                     `json:"vmid"`
	Name           string                  `json:"name"`
	Status         string                  `json:"status"`
	QMPStatus      string                  `json:"qmp_status,omitempty"`
	CPUPercent     float64                 `json:"cpu_percent"`
	CPUs           float64                 `json:"cpus"`
	MemUsageBytes  uint64                  `json:"mem_usage_bytes"`
	MemLimitBytes  uint64                  `json:"mem_limit_bytes"`
	MemPercent     float64                 `json:"mem_percent"`
	SwapUsageBytes uint64                  `json:"swap_usage_bytes,omitempty"`
	SwapLimitBytes uint64                  `json:"swap_limit_bytes,omitempty"`
	DiskUsageBytes uint64                  `json:"disk_usage_bytes"`
	DiskLimitBytes uint64                  `json:"disk_limit_bytes"`
	DiskReadBytes  uint64                  `json:"disk_read_bytes"`
	DiskWriteBytes uint64                  `json:"disk_write_bytes"`
	DiskReadBps    float64                 `json:"disk_read_bps"`
	DiskWriteBps   float64                 `json:"disk_write_bps"`
	NetRxBytes     uint64                  `json:"net_rx_bytes"`
	NetTxBytes     uint64                  `json:"net_tx_bytes"`
	NetRxBps       float64                 `json:"net_rx_bps"`
	NetTxBps       float64                 `json:"net_tx_bps"`
	UptimeSec      uint64                  `json:"uptime_sec"`
	PID            int                     `json:"pid,omitempty"`
	Tags           []string                `json:"tags,omitempty"`
	Template       bool                    `json:"template,omitempty"`
	Lock           string                  `json:"lock,omitempty"`
	HAState        string                  `json:"ha_state,omitempty"`
	FileIO         *DockerFileIOStats      `json:"file_io,omitempty"`
	OSType         string                  `json:"os_type,omitempty"`
	Cores          int                     `json:"cores,omitempty"`
	Sockets        int                     `json:"sockets,omitempty"`
	MemoryMB       int64                   `json:"memory_mb,omitempty"`
	BalloonMB      int64                   `json:"balloon_mb,omitempty"`
	OnBoot         bool                    `json:"on_boot"`
	Protection     bool                    `json:"protection"`
	AgentEnabled   bool                    `json:"agent_enabled"`
	BootOrder      string                  `json:"boot_order,omitempty"`
	Description    string                  `json:"description,omitempty"`
	Disks          []ProxmoxDiskInfo       `json:"disks"`
	NICs           []ProxmoxNICInfo        `json:"nics"`
	Interfaces     []ProxmoxGuestInterface `json:"interfaces"`
	Snapshots      []ProxmoxSnapshotInfo   `json:"snapshots"`
	Config         []ProxmoxConfigEntry    `json:"config"`
}

type pveIOSample struct {
	diskRead  uint64
	diskWrite uint64
	netRx     uint64
	netTx     uint64
	at        time.Time
}

type ProxmoxCollector struct {
	pveshBin   string
	pveDir     string
	cmdRunner  func(ctx context.Context, name string, args ...string) ([]byte, error)
	hostnameFn func() (string, error)
	statFn     func(string) (os.FileInfo, error)
	readlinkFn func(string) (string, error)

	summaryMu          sync.Mutex
	cachedSummary      *ProxmoxTelemetrySummary
	cachedAt           time.Time
	summaryNextRefresh time.Time
	summaryRefreshing  bool
	cachedNodeInfo     *ProxmoxNodeInfo
	nodeInfoAt         time.Time

	prevIOMu sync.Mutex
	prevIO   map[string]pveIOSample
}

func NewProxmoxCollector() *ProxmoxCollector {
	return &ProxmoxCollector{
		pveshBin:   resolveExecutable("/usr/bin/pvesh", "pvesh"),
		pveDir:     defaultPVEConfigDir,
		cmdRunner:  defaultLimitedCmdRunner,
		hostnameFn: os.Hostname,
		statFn:     os.Stat,
		readlinkFn: os.Readlink,
		prevIO:     make(map[string]pveIOSample),
	}
}

func resolveExecutable(preferred, name string) string {
	if preferred != "" {
		if fi, err := os.Stat(preferred); err == nil && !fi.IsDir() {
			return preferred
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.max <= 0 {
		return len(p), nil
	}
	remain := c.max - c.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = c.buf.Write(p[:remain])
			c.truncated = true
		} else {
			_, _ = c.buf.Write(p)
		}
	} else {
		c.truncated = true
	}
	return len(p), nil
}

func defaultLimitedCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	stdout := &cappedBuffer{max: pveCmdMaxOutputBytes}
	stderr := &limitedBuffer{max: 4096}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err != nil {
		errTxt := strings.TrimSpace(stderr.String())
		if errTxt != "" {
			return stdout.buf.Bytes(), fmt.Errorf("%w: %s", err, errTxt)
		}
		return stdout.buf.Bytes(), err
	}
	if stdout.truncated {
		return stdout.buf.Bytes(), fmt.Errorf("command output exceeded %d bytes", pveCmdMaxOutputBytes)
	}
	return stdout.buf.Bytes(), nil
}

func (p *ProxmoxCollector) availableCheck() error {
	if p == nil {
		return fmt.Errorf("proxmox collector uninitialized")
	}
	if strings.TrimSpace(p.pveshBin) == "" {
		return fmt.Errorf("pvesh binary not found")
	}
	fi, err := p.statFn(p.pveDir)
	if err != nil {
		return fmt.Errorf("%s unavailable: %w", p.pveDir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", p.pveDir)
	}
	return nil
}

func (p *ProxmoxCollector) pveshGetJSON(ctx context.Context, apiPath string, out any) error {
	raw, err := p.cmdRunner(ctx, p.pveshBin, "get", apiPath, "--output-format", "json")
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty output from pvesh %s", apiPath)
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return fmt.Errorf("parse pvesh %s: %w", apiPath, err)
	}
	return nil
}

type pveVersionResp struct {
	Version string `json:"version"`
	Release string `json:"release"`
}

type pveClusterStatusItem struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	ID      string   `json:"id"`
	NodeID  pveInt64 `json:"nodeid"`
	IP      string   `json:"ip"`
	Local   pveBool  `json:"local"`
	Online  pveBool  `json:"online"`
	Quorate pveBool  `json:"quorate"`
}

type pveGuestRaw struct {
	VMID      pveInt64   `json:"vmid"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	QMPStatus string     `json:"qmpstatus"`
	CPU       pveFloat64 `json:"cpu"`
	CPUs      pveFloat64 `json:"cpus"`
	Mem       pveInt64   `json:"mem"`
	MaxMem    pveInt64   `json:"maxmem"`
	Swap      pveInt64   `json:"swap"`
	MaxSwap   pveInt64   `json:"maxswap"`
	Disk      pveInt64   `json:"disk"`
	MaxDisk   pveInt64   `json:"maxdisk"`
	DiskRead  pveInt64   `json:"diskread"`
	DiskWrite pveInt64   `json:"diskwrite"`
	NetIn     pveInt64   `json:"netin"`
	NetOut    pveInt64   `json:"netout"`
	Uptime    pveInt64   `json:"uptime"`
	PID       pveInt64   `json:"pid"`
	Tags      string     `json:"tags"`
	Template  pveBool    `json:"template"`
	Lock      string     `json:"lock"`
	HA        struct {
		State string `json:"state"`
	} `json:"ha"`
}

type pveStorageRaw struct {
	Storage string     `json:"storage"`
	Type    string     `json:"type"`
	Active  pveBool    `json:"active"`
	Enabled pveBool    `json:"enabled"`
	Shared  pveBool    `json:"shared"`
	Used    pveInt64   `json:"used"`
	Total   pveInt64   `json:"total"`
	Avail   pveInt64   `json:"avail"`
	UsedPct pveFloat64 `json:"used_fraction"`
	Content string     `json:"content"`
}

func (p *ProxmoxCollector) resolveNodeInfo(ctx context.Context) (*ProxmoxNodeInfo, error) {
	info := &ProxmoxNodeInfo{}

	var wg sync.WaitGroup
	var ver pveVersionResp
	var clusterItems []pveClusterStatusItem
	var clusterErr error

	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = p.pveshGetJSON(ctx, "/version", &ver)
	}()
	go func() {
		defer wg.Done()
		clusterErr = p.pveshGetJSON(ctx, "/cluster/status", &clusterItems)
	}()
	wg.Wait()

	info.PVEVersion = ver.Version
	info.Release = ver.Release

	if clusterErr == nil {
		for _, item := range clusterItems {
			switch strings.ToLower(item.Type) {
			case "cluster":
				info.ClusterName = item.Name
				q := bool(item.Quorate)
				info.Quorate = &q
			case "node":
				cn := ProxmoxClusterNode{
					Name:   item.Name,
					ID:     int(item.NodeID),
					IP:     item.IP,
					Online: bool(item.Online),
					Local:  bool(item.Local),
				}
				info.ClusterNodes = append(info.ClusterNodes, cn)
				if bool(item.Local) && info.NodeName == "" {
					info.NodeName = item.Name
				}
			}
		}
	}

	if info.NodeName == "" {
		info.NodeName = p.resolveLocalNodeNameFast()
	}
	if info.NodeName == "" {
		return info, fmt.Errorf("unable to resolve local proxmox node name")
	}
	return info, nil
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	b := *v
	return &b
}

func cloneProxmoxSummary(s *ProxmoxTelemetrySummary) *ProxmoxTelemetrySummary {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Quorate = cloneBoolPtr(s.Quorate)
	return &cp
}

func cloneProxmoxNodeInfo(info *ProxmoxNodeInfo) *ProxmoxNodeInfo {
	if info == nil {
		return nil
	}
	cp := *info
	cp.Quorate = cloneBoolPtr(info.Quorate)
	if len(info.ClusterNodes) > 0 {
		cp.ClusterNodes = append([]ProxmoxClusterNode(nil), info.ClusterNodes...)
	}
	return &cp
}

func (p *ProxmoxCollector) resolveLocalNodeNameFast() string {
	readlink := p.readlinkFn
	if readlink == nil {
		readlink = os.Readlink
	}
	if p.pveDir != "" {
		if target, err := readlink(filepath.Join(p.pveDir, "local")); err == nil {
			base := strings.TrimSpace(filepath.Base(target))
			if base != "" && base != "." && base != ".." && base != "/" && base != "local" {
				return base
			}
		}
	}
	hnFn := p.hostnameFn
	if hnFn == nil {
		hnFn = os.Hostname
	}
	if hn, err := hnFn(); err == nil {
		short := strings.Split(strings.TrimSpace(hn), ".")[0]
		if short != "" {
			return short
		}
	}
	return ""
}

// Summary returns a Proxmox telemetry summary cached for 30s (stale-while-revalidate), or nil on non-PVE hosts.
func (p *ProxmoxCollector) Summary(ctx context.Context) *ProxmoxTelemetrySummary {
	if err := p.availableCheck(); err != nil {
		p.summaryMu.Lock()
		p.cachedSummary = nil
		p.cachedAt = time.Time{}
		p.summaryNextRefresh = time.Time{}
		p.cachedNodeInfo = nil
		p.nodeInfoAt = time.Time{}
		p.summaryMu.Unlock()
		return nil
	}

	p.summaryMu.Lock()
	if p.cachedSummary != nil {
		cp := cloneProxmoxSummary(p.cachedSummary)
		if time.Now().Before(p.summaryNextRefresh) {
			p.summaryMu.Unlock()
			return cp
		}
		if !p.summaryRefreshing {
			p.summaryRefreshing = true
			go func() {
				defer func() {
					p.summaryMu.Lock()
					p.summaryRefreshing = false
					p.summaryMu.Unlock()
				}()
				p.refreshSummary(context.Background())
			}()
		}
		p.summaryMu.Unlock()
		return cp
	}
	p.summaryMu.Unlock()

	return p.refreshSummary(ctx)
}

func (p *ProxmoxCollector) refreshSummary(ctx context.Context) *ProxmoxTelemetrySummary {
	reqCtx, cancel := context.WithTimeout(ctx, pveSummaryTimeout)
	defer cancel()

	var nodeInfo *ProxmoxNodeInfo
	p.summaryMu.Lock()
	if p.cachedNodeInfo != nil && p.cachedNodeInfo.NodeName != "" && time.Since(p.nodeInfoAt) < pveNodeInfoCacheTTL {
		nodeInfo = cloneProxmoxNodeInfo(p.cachedNodeInfo)
	}
	p.summaryMu.Unlock()

	if nodeInfo == nil {
		var err error
		nodeInfo, err = p.resolveNodeInfo(reqCtx)
		if err != nil {
			p.summaryMu.Lock()
			defer p.summaryMu.Unlock()
			if p.cachedSummary != nil {
				p.summaryNextRefresh = time.Now().Add(pveSummaryRetryTTL)
				return cloneProxmoxSummary(p.cachedSummary)
			}
			return nil
		}
		p.summaryMu.Lock()
		p.cachedNodeInfo = cloneProxmoxNodeInfo(nodeInfo)
		p.nodeInfoAt = time.Now()
		p.summaryMu.Unlock()
	}

	var qemuList, lxcList []pveGuestRaw
	var qemuErr, lxcErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		qemuErr = p.pveshGetJSON(reqCtx, "/nodes/"+nodeInfo.NodeName+"/qemu", &qemuList)
	}()
	go func() {
		defer wg.Done()
		lxcErr = p.pveshGetJSON(reqCtx, "/nodes/"+nodeInfo.NodeName+"/lxc", &lxcList)
	}()
	wg.Wait()

	p.summaryMu.Lock()
	defer p.summaryMu.Unlock()
	return p.mergeSummaryLocked(nodeInfo, qemuList, qemuErr, lxcList, lxcErr)
}

func (p *ProxmoxCollector) mergeSummaryLocked(
	nodeInfo *ProxmoxNodeInfo,
	qemuList []pveGuestRaw,
	qemuErr error,
	lxcList []pveGuestRaw,
	lxcErr error,
) *ProxmoxTelemetrySummary {
	now := time.Now()
	if qemuErr != nil && lxcErr != nil {
		if p.cachedSummary != nil {
			if nodeInfo != nil {
				if p.cachedSummary.PVEVersion == "" && nodeInfo.PVEVersion != "" {
					p.cachedSummary.PVEVersion = nodeInfo.PVEVersion
				}
				if p.cachedSummary.ClusterName == "" && nodeInfo.ClusterName != "" {
					p.cachedSummary.ClusterName = nodeInfo.ClusterName
				}
				if p.cachedSummary.Quorate == nil && nodeInfo.Quorate != nil {
					p.cachedSummary.Quorate = cloneBoolPtr(nodeInfo.Quorate)
				}
			}
			p.summaryNextRefresh = now.Add(pveSummaryRetryTTL)
			return cloneProxmoxSummary(p.cachedSummary)
		}
		if nodeInfo == nil || nodeInfo.PVEVersion == "" {
			return nil
		}
		sum := &ProxmoxTelemetrySummary{
			Available:   true,
			Node:        nodeInfo.NodeName,
			PVEVersion:  nodeInfo.PVEVersion,
			ClusterName: nodeInfo.ClusterName,
			Quorate:     cloneBoolPtr(nodeInfo.Quorate),
		}
		p.cachedSummary = sum
		p.cachedAt = now
		p.summaryNextRefresh = now.Add(pveSummaryRetryTTL)
		return cloneProxmoxSummary(sum)
	}

	sum := &ProxmoxTelemetrySummary{
		Available: true,
	}
	if nodeInfo != nil {
		sum.Node = nodeInfo.NodeName
		sum.PVEVersion = nodeInfo.PVEVersion
		sum.ClusterName = nodeInfo.ClusterName
		sum.Quorate = cloneBoolPtr(nodeInfo.Quorate)
	}
	if p.cachedSummary != nil {
		if sum.Node == "" {
			sum.Node = p.cachedSummary.Node
		}
		if sum.PVEVersion == "" {
			sum.PVEVersion = p.cachedSummary.PVEVersion
		}
		if sum.ClusterName == "" {
			sum.ClusterName = p.cachedSummary.ClusterName
		}
		if sum.Quorate == nil {
			sum.Quorate = cloneBoolPtr(p.cachedSummary.Quorate)
		}
	}

	if qemuErr == nil {
		qRun, qStop := countGuestStates(qemuList)
		sum.QEMUTotal = len(qemuList)
		sum.QEMURunning = qRun
		sum.QEMUStopped = qStop
	} else if p.cachedSummary != nil {
		sum.QEMUTotal = p.cachedSummary.QEMUTotal
		sum.QEMURunning = p.cachedSummary.QEMURunning
		sum.QEMUStopped = p.cachedSummary.QEMUStopped
	}

	if lxcErr == nil {
		lRun, lStop := countGuestStates(lxcList)
		sum.LXCTotal = len(lxcList)
		sum.LXCRunning = lRun
		sum.LXCStopped = lStop
	} else if p.cachedSummary != nil {
		sum.LXCTotal = p.cachedSummary.LXCTotal
		sum.LXCRunning = p.cachedSummary.LXCRunning
		sum.LXCStopped = p.cachedSummary.LXCStopped
	}

	p.cachedSummary = sum
	p.cachedAt = now
	if qemuErr == nil && lxcErr == nil {
		p.summaryNextRefresh = now.Add(pveSummaryCacheTTL)
	} else {
		p.summaryNextRefresh = now.Add(pveSummaryRetryTTL)
	}
	return cloneProxmoxSummary(sum)
}

func countGuestStates(list []pveGuestRaw) (running, stopped int) {
	for _, g := range list {
		if strings.EqualFold(g.Status, "running") {
			running++
		} else {
			stopped++
		}
	}
	return running, stopped
}

func (p *ProxmoxCollector) Collect(ctx context.Context) ProxmoxSnapshot {
	now := time.Now().UTC()
	snap := ProxmoxSnapshot{
		CollectedAt: now,
		Guests:      []ProxmoxGuestInfo{},
		Storages:    []ProxmoxStorageInfo{},
	}
	if err := p.availableCheck(); err != nil {
		snap.Reason = err.Error()
		return snap
	}

	reqCtx, cancel := context.WithTimeout(ctx, pveCollectTimeout)
	defer cancel()

	nodeInfo, err := p.resolveNodeInfo(reqCtx)
	if err != nil {
		snap.Reason = err.Error()
		return snap
	}

	var qemuRaw, lxcRaw []pveGuestRaw
	var storRaw []pveStorageRaw
	var qemuErr, lxcErr, storErr error

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		qemuErr = p.pveshGetJSON(reqCtx, "/nodes/"+nodeInfo.NodeName+"/qemu", &qemuRaw)
	}()
	go func() {
		defer wg.Done()
		lxcErr = p.pveshGetJSON(reqCtx, "/nodes/"+nodeInfo.NodeName+"/lxc", &lxcRaw)
	}()
	go func() {
		defer wg.Done()
		storErr = p.pveshGetJSON(reqCtx, "/nodes/"+nodeInfo.NodeName+"/storage", &storRaw)
	}()
	wg.Wait()

	if qemuErr != nil && lxcErr != nil && storErr != nil {
		snap.Reason = fmt.Sprintf("failed to query proxmox node %s: %v", nodeInfo.NodeName, qemuErr)
		return snap
	}

	snap.Available = true
	snap.Node = nodeInfo

	p.summaryMu.Lock()
	p.cachedNodeInfo = cloneProxmoxNodeInfo(nodeInfo)
	p.nodeInfoAt = time.Now()
	p.mergeSummaryLocked(nodeInfo, qemuRaw, qemuErr, lxcRaw, lxcErr)
	p.summaryMu.Unlock()

	activeKeys := make(map[string]struct{}, len(qemuRaw)+len(lxcRaw))
	for _, g := range qemuRaw {
		info := p.rawToGuestInfo("qemu", g, now)
		activeKeys[guestSampleKey("qemu", info.VMID)] = struct{}{}
		snap.Guests = append(snap.Guests, info)
	}
	for _, g := range lxcRaw {
		info := p.rawToGuestInfo("lxc", g, now)
		activeKeys[guestSampleKey("lxc", info.VMID)] = struct{}{}
		snap.Guests = append(snap.Guests, info)
	}
	p.pruneIO(activeKeys)

	sort.Slice(snap.Guests, func(i, j int) bool {
		ri := snap.Guests[i].Status == "running"
		rj := snap.Guests[j].Status == "running"
		if ri != rj {
			return ri
		}
		if snap.Guests[i].Type != snap.Guests[j].Type {
			return snap.Guests[i].Type > snap.Guests[j].Type // qemu before lxc
		}
		return snap.Guests[i].VMID < snap.Guests[j].VMID
	})

	for _, st := range storRaw {
		used := nonNegUint64(int64(st.Used))
		total := nonNegUint64(int64(st.Total))
		avail := nonNegUint64(int64(st.Avail))
		var pct float64
		if total > 0 {
			pct = (float64(used) / float64(total)) * 100.0
		} else if st.UsedPct > 0 {
			pct = float64(st.UsedPct) * 100.0
		}
		var contents []string
		for _, c := range strings.Split(st.Content, ",") {
			if tr := strings.TrimSpace(c); tr != "" {
				contents = append(contents, tr)
			}
		}
		snap.Storages = append(snap.Storages, ProxmoxStorageInfo{
			Storage:     st.Storage,
			Type:        st.Type,
			Active:      bool(st.Active),
			Enabled:     bool(st.Enabled),
			Shared:      bool(st.Shared),
			UsedBytes:   used,
			TotalBytes:  total,
			AvailBytes:  avail,
			UsedPercent: pct,
			Content:     contents,
		})
	}
	sort.Slice(snap.Storages, func(i, j int) bool {
		return snap.Storages[i].Storage < snap.Storages[j].Storage
	})

	return snap
}

func (p *ProxmoxCollector) InspectGuest(ctx context.Context, guestType string, vmid int) (*ProxmoxGuestDetail, int, error) {
	gt := strings.ToLower(strings.TrimSpace(guestType))
	if gt != "qemu" && gt != "lxc" {
		return nil, 400, fmt.Errorf("invalid proxmox guest type %q (must be qemu or lxc)", guestType)
	}
	if vmid < 1 || vmid > 999999999 {
		return nil, 400, fmt.Errorf("invalid vmid %d", vmid)
	}
	if err := p.availableCheck(); err != nil {
		return nil, 503, fmt.Errorf("proxmox unavailable: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, pveInspectTimeout)
	defer cancel()

	nodeInfo, err := p.resolveNodeInfo(reqCtx)
	if err != nil {
		return nil, 502, err
	}

	basePath := fmt.Sprintf("/nodes/%s/%s/%d", nodeInfo.NodeName, gt, vmid)
	var curRaw pveGuestRaw
	var cfgRaw map[string]any
	var snapsRaw []struct {
		Name        string   `json:"name"`
		SnapTime    pveInt64 `json:"snaptime"`
		Description string   `json:"description"`
		VMState     pveBool  `json:"vmstate"`
		Parent      string   `json:"parent"`
	}
	var statusErr, cfgErr error

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		statusErr = p.pveshGetJSON(reqCtx, basePath+"/status/current", &curRaw)
	}()
	go func() {
		defer wg.Done()
		cfgErr = p.pveshGetJSON(reqCtx, basePath+"/config", &cfgRaw)
	}()
	go func() {
		defer wg.Done()
		_ = p.pveshGetJSON(reqCtx, basePath+"/snapshot", &snapsRaw)
	}()
	wg.Wait()

	if statusErr != nil && cfgErr != nil {
		if isPVENotFoundErr(statusErr) || isPVENotFoundErr(cfgErr) {
			return nil, 404, fmt.Errorf("%s %d not found on node %s", gt, vmid, nodeInfo.NodeName)
		}
		return nil, 502, statusErr
	}
	if curRaw.VMID == 0 {
		curRaw.VMID = pveInt64(vmid)
	}
	now := time.Now().UTC()
	gi := p.rawToGuestInfo(gt, curRaw, now)

	detail := &ProxmoxGuestDetail{
		Node:           nodeInfo.NodeName,
		Type:           gt,
		VMID:           vmid,
		Name:           gi.Name,
		Status:         gi.Status,
		QMPStatus:      gi.QMPStatus,
		CPUPercent:     gi.CPUPercent,
		CPUs:           gi.CPUs,
		MemUsageBytes:  gi.MemUsageBytes,
		MemLimitBytes:  gi.MemLimitBytes,
		MemPercent:     gi.MemPercent,
		SwapUsageBytes: gi.SwapUsageBytes,
		SwapLimitBytes: gi.SwapLimitBytes,
		DiskUsageBytes: gi.DiskUsageBytes,
		DiskLimitBytes: gi.DiskLimitBytes,
		DiskReadBytes:  gi.DiskReadBytes,
		DiskWriteBytes: gi.DiskWriteBytes,
		DiskReadBps:    gi.DiskReadBps,
		DiskWriteBps:   gi.DiskWriteBps,
		NetRxBytes:     gi.NetRxBytes,
		NetTxBytes:     gi.NetTxBytes,
		NetRxBps:       gi.NetRxBps,
		NetTxBps:       gi.NetTxBps,
		UptimeSec:      gi.UptimeSec,
		PID:            gi.PID,
		Tags:           gi.Tags,
		Template:       gi.Template,
		Lock:           gi.Lock,
		HAState:        gi.HAState,
		Disks:          []ProxmoxDiskInfo{},
		NICs:           []ProxmoxNICInfo{},
		Interfaces:     []ProxmoxGuestInterface{},
		Snapshots:      []ProxmoxSnapshotInfo{},
		Config:         []ProxmoxConfigEntry{},
	}

	if gi.PID > 0 && gi.Status == "running" {
		if fio, ok := readDockerProcessFileIO(gi.PID); ok {
			detail.FileIO = &fio
		}
	}

	if len(cfgRaw) > 0 {
		if detail.Name == "" || detail.Name == fmt.Sprintf("%s-%d", gt, vmid) {
			if n := anyToString(cfgRaw["name"]); n != "" {
				detail.Name = n
			} else if hn := anyToString(cfgRaw["hostname"]); hn != "" {
				detail.Name = hn
			}
		}
		detail.OSType = anyToString(cfgRaw["ostype"])
		detail.Cores = int(anyToInt64(cfgRaw["cores"]))
		detail.Sockets = int(anyToInt64(cfgRaw["sockets"]))
		detail.MemoryMB = anyToInt64(cfgRaw["memory"])
		detail.BalloonMB = anyToInt64(cfgRaw["balloon"])
		detail.OnBoot = anyToBool(cfgRaw["onboot"])
		detail.Protection = anyToBool(cfgRaw["protection"])
		detail.AgentEnabled = parseAgentEnabled(cfgRaw["agent"])
		detail.BootOrder = anyToString(cfgRaw["boot"])
		detail.Description = anyToString(cfgRaw["description"])

		keys := make([]string, 0, len(cfgRaw))
		for k := range cfgRaw {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := anyToString(cfgRaw[k])
			if pveDiskKeyRe.MatchString(k) {
				detail.Disks = append(detail.Disks, parsePVEDiskEntry(k, val))
			} else if pveNICKeyRe.MatchString(k) {
				detail.NICs = append(detail.NICs, parsePVENICEntry(k, val))
			}
			masked := isSensitivePVEKey(k)
			outVal := val
			if masked && outVal != "" {
				outVal = "***"
			}
			detail.Config = append(detail.Config, ProxmoxConfigEntry{
				Key:    k,
				Value:  outVal,
				Masked: masked,
			})
		}
	}

	for _, s := range snapsRaw {
		if s.Name == "current" {
			continue
		}
		detail.Snapshots = append(detail.Snapshots, ProxmoxSnapshotInfo{
			Name:        s.Name,
			SnapTime:    int64(s.SnapTime),
			Description: s.Description,
			VMState:     bool(s.VMState),
			Parent:      s.Parent,
		})
	}

	// Best-effort guest interface IP discovery when running (2s timeout)
	if detail.Status == "running" {
		ifCtx, ifCancel := context.WithTimeout(ctx, 2*time.Second)
		if gt == "lxc" {
			var ifaces []struct {
				Name   string `json:"name"`
				HWAddr string `json:"hwaddr"`
				Inet   string `json:"inet"`
				Inet6  string `json:"inet6"`
			}
			if p.pveshGetJSON(ifCtx, basePath+"/interfaces", &ifaces) == nil {
				for _, iface := range ifaces {
					var ips []string
					if iface.Inet != "" {
						ips = append(ips, iface.Inet)
					}
					if iface.Inet6 != "" {
						ips = append(ips, iface.Inet6)
					}
					detail.Interfaces = append(detail.Interfaces, ProxmoxGuestInterface{
						Name:   iface.Name,
						HWAddr: iface.HWAddr,
						IPs:    ips,
					})
				}
			}
		} else if detail.AgentEnabled {
			rawIf, err := p.cmdRunner(ifCtx, p.pveshBin, "get", basePath+"/agent/network-get-interfaces", "--output-format", "json")
			if err == nil {
				detail.Interfaces = parseQEMUGuestInterfaces(rawIf)
			}
		}
		ifCancel()
	}

	return detail, 200, nil
}

func (p *ProxmoxCollector) rawToGuestInfo(gt string, g pveGuestRaw, now time.Time) ProxmoxGuestInfo {
	vmid := int(g.VMID)
	name := strings.TrimSpace(g.Name)
	if name == "" {
		name = fmt.Sprintf("%s-%d", gt, vmid)
	}
	memUsed := nonNegUint64(int64(g.Mem))
	memLim := nonNegUint64(int64(g.MaxMem))
	var memPct float64
	if memLim > 0 {
		memPct = (float64(memUsed) / float64(memLim)) * 100.0
	}
	dRead := nonNegUint64(int64(g.DiskRead))
	dWrite := nonNegUint64(int64(g.DiskWrite))
	nRx := nonNegUint64(int64(g.NetIn))
	nTx := nonNegUint64(int64(g.NetOut))
	dRBps, dWBps, nRBps, nTBps := p.computeIORates(guestSampleKey(gt, vmid), dRead, dWrite, nRx, nTx, now)

	var tags []string
	for _, t := range strings.FieldsFunc(g.Tags, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if tr := strings.TrimSpace(t); tr != "" {
			tags = append(tags, tr)
		}
	}

	return ProxmoxGuestInfo{
		Type:           gt,
		VMID:           vmid,
		Name:           name,
		Status:         strings.ToLower(strings.TrimSpace(g.Status)),
		QMPStatus:      strings.ToLower(strings.TrimSpace(g.QMPStatus)),
		CPUPercent:     float64(g.CPU) * 100.0,
		CPUs:           float64(g.CPUs),
		MemUsageBytes:  memUsed,
		MemLimitBytes:  memLim,
		MemPercent:     memPct,
		SwapUsageBytes: nonNegUint64(int64(g.Swap)),
		SwapLimitBytes: nonNegUint64(int64(g.MaxSwap)),
		DiskUsageBytes: nonNegUint64(int64(g.Disk)),
		DiskLimitBytes: nonNegUint64(int64(g.MaxDisk)),
		DiskReadBytes:  dRead,
		DiskWriteBytes: dWrite,
		DiskReadBps:    dRBps,
		DiskWriteBps:   dWBps,
		NetRxBytes:     nRx,
		NetTxBytes:     nTx,
		NetRxBps:       nRBps,
		NetTxBps:       nTBps,
		UptimeSec:      nonNegUint64(int64(g.Uptime)),
		PID:            int(g.PID),
		Tags:           tags,
		Template:       bool(g.Template),
		Lock:           g.Lock,
		HAState:        g.HA.State,
	}
}

func (p *ProxmoxCollector) computeIORates(key string, dr, dw, nr, nt uint64, now time.Time) (float64, float64, float64, float64) {
	p.prevIOMu.Lock()
	defer p.prevIOMu.Unlock()
	prev, ok := p.prevIO[key]
	p.prevIO[key] = pveIOSample{
		diskRead:  dr,
		diskWrite: dw,
		netRx:     nr,
		netTx:     nt,
		at:        now,
	}
	if !ok {
		return 0, 0, 0, 0
	}
	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 {
		return 0, 0, 0, 0
	}
	var drBps, dwBps, nrBps, ntBps float64
	if dr >= prev.diskRead {
		drBps = float64(dr-prev.diskRead) / dt
	}
	if dw >= prev.diskWrite {
		dwBps = float64(dw-prev.diskWrite) / dt
	}
	if nr >= prev.netRx {
		nrBps = float64(nr-prev.netRx) / dt
	}
	if nt >= prev.netTx {
		ntBps = float64(nt-prev.netTx) / dt
	}
	return drBps, dwBps, nrBps, ntBps
}

func (p *ProxmoxCollector) pruneIO(active map[string]struct{}) {
	p.prevIOMu.Lock()
	defer p.prevIOMu.Unlock()
	for k := range p.prevIO {
		if _, ok := active[k]; !ok {
			delete(p.prevIO, k)
		}
	}
}

func guestSampleKey(gt string, vmid int) string {
	return fmt.Sprintf("%s:%d", gt, vmid)
}

func nonNegUint64(v int64) uint64 {
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

func isPVENotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "does not exist") || strings.Contains(low, "no such") || strings.Contains(low, "not found")
}

func isSensitivePVEKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, sub := range pveSensitiveRe {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}

func anyToString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.Itoa(t)
	case bool:
		if t {
			return "1"
		}
		return "0"
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(b)
	}
}

func anyToInt64(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case int64:
		return t
	case int:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n
	default:
		return 0
	}
}

func anyToBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case float64:
		return t != 0
	case int64:
		return t != 0
	case int:
		return t != 0
	case string:
		low := strings.ToLower(strings.TrimSpace(t))
		return low == "1" || low == "true" || low == "yes"
	default:
		return false
	}
}

func parseAgentEnabled(v any) bool {
	s := strings.TrimSpace(anyToString(v))
	if s == "" || s == "0" || strings.EqualFold(s, "false") {
		return false
	}
	first := strings.Split(s, ",")[0]
	first = strings.TrimSpace(first)
	if strings.HasPrefix(first, "enabled=") {
		first = strings.TrimPrefix(first, "enabled=")
	}
	return first == "1" || strings.EqualFold(first, "true")
}

func parsePVEDiskEntry(key, raw string) ProxmoxDiskInfo {
	info := ProxmoxDiskInfo{
		Key:    key,
		Backup: true,
	}
	parts := strings.Split(raw, ",")
	var opts []string
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i == 0 && !strings.Contains(part, "=") {
			info.Volume = part
			if colon := strings.IndexByte(part, ':'); colon > 0 {
				info.Storage = part[:colon]
			}
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			opts = append(opts, part)
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		switch k {
		case "volume", "file":
			info.Volume = v
			if colon := strings.IndexByte(v, ':'); colon > 0 {
				info.Storage = v[:colon]
			}
		case "size":
			info.Size = v
		case "ro":
			info.ReadOnly = v == "1" || strings.EqualFold(v, "true")
			opts = append(opts, part)
		case "backup":
			info.Backup = v != "0" && !strings.EqualFold(v, "false")
			opts = append(opts, part)
		default:
			opts = append(opts, part)
		}
	}
	if info.Volume == "" {
		info.Volume = raw
	}
	info.Options = strings.Join(opts, ",")
	return info
}

func parsePVENICEntry(key, raw string) ProxmoxNICInfo {
	info := ProxmoxNICInfo{Key: key}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		switch k {
		case "virtio", "e1000", "e1000e", "rtl8139", "vmxnet3":
			info.Model = k
			info.MAC = v
		case "model":
			info.Model = v
		case "hwaddr":
			info.MAC = v
		case "bridge":
			info.Bridge = v
		case "tag":
			info.VLAN = v
		case "firewall":
			info.Firewall = v == "1" || strings.EqualFold(v, "true")
		case "rate":
			info.Rate = v
		case "name":
			if info.Model == "" {
				info.Model = v
			}
		}
	}
	return info
}

func parseQEMUGuestInterfaces(raw []byte) []ProxmoxGuestInterface {
	type qgaIface struct {
		Name        string `json:"name"`
		HWAddr      string `json:"hardware-address"`
		IPAddresses []struct {
			IPAddress string `json:"ip-address"`
			Prefix    int    `json:"prefix"`
		} `json:"ip-addresses"`
	}
	var list []qgaIface
	var wrapped struct {
		Result []qgaIface `json:"result"`
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &wrapped); err == nil {
			list = wrapped.Result
		}
	} else if trimmed[0] == '[' {
		_ = json.Unmarshal(trimmed, &list)
	}
	out := make([]ProxmoxGuestInterface, 0, len(list))
	for _, item := range list {
		var ips []string
		for _, ip := range item.IPAddresses {
			if ip.IPAddress == "" {
				continue
			}
			if ip.Prefix > 0 {
				ips = append(ips, fmt.Sprintf("%s/%d", ip.IPAddress, ip.Prefix))
			} else {
				ips = append(ips, ip.IPAddress)
			}
		}
		out = append(out, ProxmoxGuestInterface{
			Name:   item.Name,
			HWAddr: item.HWAddr,
			IPs:    ips,
		})
	}
	return out
}
