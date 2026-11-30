package collector

import (
	"bufio"
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type TelemetrySnapshot struct {
	CollectedAt      time.Time      `json:"collected_at"`
	CPUPercent       float64        `json:"cpu_percent"`
	Load1            float64        `json:"load1"`
	Load5            float64        `json:"load5"`
	Load15           float64        `json:"load15"`
	MemTotalBytes    uint64         `json:"mem_total_bytes"`
	MemUsedBytes     uint64         `json:"mem_used_bytes"`
	SwapTotalBytes   uint64         `json:"swap_total_bytes"`
	SwapUsedBytes    uint64         `json:"swap_used_bytes"`
	DiskTotalBytes   uint64         `json:"disk_total_bytes"`
	DiskUsedBytes    uint64         `json:"disk_used_bytes"`
	DiskReadBps      float64        `json:"disk_read_bps"`
	DiskWriteBps     float64        `json:"disk_write_bps"`
	NetRxBps         float64        `json:"net_rx_bps"`
	NetTxBps         float64        `json:"net_tx_bps"`
	UptimeSec        uint64         `json:"uptime_sec,omitempty"`
	AgentCPUPercent  float64        `json:"agent_cpu_percent"`
	AgentMemRSSBytes uint64         `json:"agent_mem_rss_bytes"`
	Extra            map[string]any `json:"extra,omitempty"`
}

type TelemetrySampler struct {
	mu             sync.RWMutex
	latest         TelemetrySnapshot
	prevCPU        cpuCounters
	prevDisk       diskCounters
	prevNet        netCounters
	prevAgentTicks uint64
	hasPrevAgent   bool
	prevSampleAt   time.Time
	hasPrev        bool
	docker         *DockerCollector
	storage        *StorageCollector
	fileAudit      *FileAuditWatcher
	proxmox         *ProxmoxCollector
	ceph            *CephCollector
	hardwareStorage *HardwareStorageCollector
}

func (s *TelemetrySampler) SetDockerCollector(d *DockerCollector) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.docker = d
}

func (s *TelemetrySampler) SetStorageCollector(st *StorageCollector) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storage = st
}

func (s *TelemetrySampler) SetFileAuditWatcher(fa *FileAuditWatcher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileAudit = fa
}

func (s *TelemetrySampler) SetProxmoxCollector(p *ProxmoxCollector) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proxmox = p
}

func (s *TelemetrySampler) SetCephCollector(c *CephCollector) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ceph = c
}

func (s *TelemetrySampler) SetHardwareStorageCollector(hw *HardwareStorageCollector) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hardwareStorage = hw
}

type cpuCounters struct {
	idle  uint64
	total uint64
}

type diskCounters struct {
	readSectors  uint64
	writeSectors uint64
}

type netCounters struct {
	rxBytes uint64
	txBytes uint64
}

func NewTelemetrySampler() *TelemetrySampler {
	s := &TelemetrySampler{}
	s.Sample()
	return s
}

func (s *TelemetrySampler) Start(stopCh <-chan struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			s.Sample()
		}
	}
}

func (s *TelemetrySampler) Latest() TelemetrySnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.latest
}

func (s *TelemetrySampler) Sample() TelemetrySnapshot {
	now := time.Now().UTC()
	cpu := readCPU()
	disk := readDiskIO()
	netc := readNetIO()
	l1, l5, l15 := readLoadAvg()
	memTot, memUsed, swapTot, swapUsed := readMemInfo()
	diskTot, diskUsed := readStatFS("/")
	uptimeSec := readUptimeSec()
	agentTicks, agentRSS, hasAgent := readSelfProcStat()

	s.mu.RLock()
	dockerCol := s.docker
	storageCol := s.storage
	fileAuditW := s.fileAudit
	proxmoxCol := s.proxmox
	cephCol := s.ceph
	hwStorageCol := s.hardwareStorage
	s.mu.RUnlock()

	var extra map[string]any
	if dockerCol != nil {
		if dSum := dockerCol.Summary(context.Background()); dSum != nil && dSum.Running {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["docker"] = dSum
		}
	}
	if storageCol != nil {
		if stSum := storageCol.Summary(); stSum != nil {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["storage"] = stSum
		}
	}
	if fileAuditW != nil {
		if faSum := fileAuditW.Summary(); faSum != nil {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["file_audit"] = faSum
		}
	}
	if proxmoxCol != nil {
		if pSum := proxmoxCol.Summary(context.Background()); pSum != nil && pSum.Available {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["proxmox"] = pSum
		}
	}
	if cephCol != nil {
		if cSum := cephCol.Summary(context.Background()); cSum != nil && cSum.Available {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["ceph"] = cSum
		}
	}
	if hwStorageCol != nil {
		if hwSum := hwStorageCol.Summary(context.Background()); hwSum != nil && hwSum.Available {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["hardware_storage"] = hwSum
		}
	}

	var cpuPct, diskReadBps, diskWriteBps, netRxBps, netTxBps, agentCPUPct float64
	s.mu.Lock()
	if s.hasPrev {
		dt := now.Sub(s.prevSampleAt).Seconds()
		if dt > 0 {
			dTotal := float64(cpu.total - s.prevCPU.total)
			dIdle := float64(cpu.idle - s.prevCPU.idle)
			if dTotal > 0 {
				cpuPct = ((dTotal - dIdle) / dTotal) * 100.0
				if cpuPct < 0 {
					cpuPct = 0
				}
				if s.hasPrevAgent && hasAgent && agentTicks >= s.prevAgentTicks {
					agentCPUPct = (float64(agentTicks-s.prevAgentTicks) / dTotal) * 100.0
					if agentCPUPct < 0 {
						agentCPUPct = 0
					} else if agentCPUPct > 100 {
						agentCPUPct = 100
					}
				}
			}
			if disk.readSectors >= s.prevDisk.readSectors {
				diskReadBps = float64(disk.readSectors-s.prevDisk.readSectors) * 512.0 / dt
			}
			if disk.writeSectors >= s.prevDisk.writeSectors {
				diskWriteBps = float64(disk.writeSectors-s.prevDisk.writeSectors) * 512.0 / dt
			}
			if netc.rxBytes >= s.prevNet.rxBytes {
				netRxBps = float64(netc.rxBytes-s.prevNet.rxBytes) / dt
			}
			if netc.txBytes >= s.prevNet.txBytes {
				netTxBps = float64(netc.txBytes-s.prevNet.txBytes) / dt
			}
		}
	}
	s.prevCPU = cpu
	s.prevDisk = disk
	s.prevNet = netc
	if hasAgent {
		s.prevAgentTicks = agentTicks
		s.hasPrevAgent = true
	}
	s.prevSampleAt = now
	s.hasPrev = true

	snap := TelemetrySnapshot{
		CollectedAt:      now,
		CPUPercent:       cpuPct,
		Load1:            l1,
		Load5:            l5,
		Load15:           l15,
		MemTotalBytes:    memTot,
		MemUsedBytes:     memUsed,
		SwapTotalBytes:   swapTot,
		SwapUsedBytes:    swapUsed,
		DiskTotalBytes:   diskTot,
		DiskUsedBytes:    diskUsed,
		DiskReadBps:      diskReadBps,
		DiskWriteBps:     diskWriteBps,
		NetRxBps:         netRxBps,
		NetTxBps:         netTxBps,
		UptimeSec:        uptimeSec,
		AgentCPUPercent:  agentCPUPct,
		AgentMemRSSBytes: agentRSS,
		Extra:            extra,
	}
	s.latest = snap
	s.mu.Unlock()
	return snap
}

func readCPU() cpuCounters {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuCounters{}
	}
	return ParseProcStat(string(data))
}

func ParseProcStat(content string) cpuCounters {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				return cpuCounters{}
			}
			var total, idle uint64
			for i, f := range fields[1:] {
				v, _ := strconv.ParseUint(f, 10, 64)
				total += v
				if i == 3 || i == 4 { // idle + iowait
					idle += v
				}
			}
			return cpuCounters{idle: idle, total: total}
		}
	}
	return cpuCounters{}
}

func readLoadAvg() (float64, float64, float64) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}

func readMemInfo() (memTot, memUsed, swapTot, swapUsed uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()

	vals := make(map[string]uint64)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		fields := strings.Fields(parts[1])
		if len(fields) == 0 {
			continue
		}
		v, _ := strconv.ParseUint(fields[0], 10, 64)
		vals[key] = v * 1024
	}
	memTot = vals["MemTotal"]
	avail := vals["MemAvailable"]
	if avail == 0 {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	if memTot > avail {
		memUsed = memTot - avail
	}
	swapTot = vals["SwapTotal"]
	if swapTot > vals["SwapFree"] {
		swapUsed = swapTot - vals["SwapFree"]
	}
	return
}

func readStatFS(path string) (total, used uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	total = st.Blocks * uint64(st.Bsize)
	avail := st.Bfree * uint64(st.Bsize)
	if total > avail {
		used = total - avail
	}
	return
}

func readDiskIO() diskCounters {
	data, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return diskCounters{}
	}
	var out diskCounters
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		dev := fields[2]
		if strings.HasPrefix(dev, "loop") || strings.HasPrefix(dev, "ram") {
			continue
		}
		// Count whole disks (sda, nvme0n1, vda, xvda) to avoid double counting partitions
		if isPartitionName(dev) {
			continue
		}
		rSec, _ := strconv.ParseUint(fields[5], 10, 64)
		wSec, _ := strconv.ParseUint(fields[9], 10, 64)
		out.readSectors += rSec
		out.writeSectors += wSec
	}
	return out
}

func isPartitionName(dev string) bool {
	if strings.HasPrefix(dev, "nvme") || strings.HasPrefix(dev, "mmcblk") {
		return strings.Contains(dev, "p") && len(dev) > 0 && dev[len(dev)-1] >= '0' && dev[len(dev)-1] <= '9'
	}
	last := dev[len(dev)-1]
	return last >= '0' && last <= '9'
}

func readNetIO() netCounters {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return netCounters{}
	}
	var out netCounters
	for _, line := range strings.Split(string(data), "\n") {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out.rxBytes += rx
		out.txBytes += tx
	}
	return out
}

func readUptimeSec() uint64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	return ParseProcUptime(string(data))
}

func ParseProcUptime(content string) uint64 {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return uint64(v)
}

func readSelfProcStat() (ticks uint64, rssBytes uint64, ok bool) {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, 0, false
	}
	return ParseProcSelfStat(string(data), uint64(os.Getpagesize()))
}

// ParseProcSelfStat extracts total CPU ticks (utime+stime) and RSS bytes from a /proc/<pid>/stat line.
func ParseProcSelfStat(content string, pageSize uint64) (ticks uint64, rssBytes uint64, ok bool) {
	lparen := strings.IndexByte(content, '(')
	rparen := strings.LastIndexByte(content, ')')
	if lparen < 0 || rparen <= lparen {
		return 0, 0, false
	}
	rest := strings.Fields(content[rparen+1:])
	if len(rest) < 22 {
		return 0, 0, false
	}
	utime, err1 := strconv.ParseUint(rest[11], 10, 64)
	stime, err2 := strconv.ParseUint(rest[12], 10, 64)
	rssPages, err3 := strconv.ParseInt(rest[21], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, false
	}
	if rssPages < 0 {
		rssPages = 0
	}
	return utime + stime, uint64(rssPages) * pageSize, true
}
