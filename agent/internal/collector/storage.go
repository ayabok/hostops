package collector

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const storageSummaryCacheTTL = 10 * time.Second

var ignoredFSTypes = map[string]bool{
	"proc":        true,
	"sysfs":       true,
	"tmpfs":       true,
	"devtmpfs":    true,
	"devpts":      true,
	"cgroup":      true,
	"cgroup2":     true,
	"overlay":     true,
	"squashfs":    true,
	"debugfs":     true,
	"tracefs":     true,
	"securityfs":  true,
	"pstore":      true,
	"mqueue":      true,
	"hugetlbfs":   true,
	"rpc_pipefs":  true,
	"autofs":      true,
	"fusectl":     true,
	"configfs":    true,
	"bpf":         true,
	"nsfs":        true,
	"efivarfs":    true,
	"binfmt_misc": true,
	"ramfs":       true,
	"fuse.lxcfs":  true,
	"fuse.portal": true,
	"fuse.gvfsd-fuse": true,
}

type FilesystemInfo struct {
	Device        string  `json:"device"`
	MountPoint    string  `json:"mount_point"`
	FSType        string  `json:"fs_type"`
	ReadOnly      bool    `json:"read_only"`
	Options       string  `json:"options"`
	TotalBytes    uint64  `json:"total_bytes"`
	UsedBytes     uint64  `json:"used_bytes"`
	AvailBytes    uint64  `json:"avail_bytes"`
	UsedPercent   float64 `json:"used_percent"`
	InodesTotal   uint64  `json:"inodes_total"`
	InodesUsed    uint64  `json:"inodes_used"`
	InodesPercent float64 `json:"inodes_percent"`
}

type DiskDeviceIO struct {
	Device          string  `json:"device"`
	ReadBps         float64 `json:"read_bps"`
	WriteBps        float64 `json:"write_bps"`
	ReadIOPS        float64 `json:"read_iops"`
	WriteIOPS       float64 `json:"write_iops"`
	ReadBytesTotal  uint64  `json:"read_bytes_total"`
	WriteBytesTotal uint64  `json:"write_bytes_total"`
	IOInProgress    uint64  `json:"io_in_progress"`
	UtilPercent     float64 `json:"util_percent"`
}

type StorageSnapshot struct {
	CollectedAt time.Time        `json:"collected_at"`
	Filesystems []FilesystemInfo `json:"filesystems"`
	Devices     []DiskDeviceIO   `json:"devices"`
}

type StorageTelemetrySummary struct {
	MountCount     int      `json:"mount_count"`
	ReadOnlyCount  int      `json:"read_only_count"`
	ReadOnlyMounts []string `json:"read_only_mounts,omitempty"`
	MaxUsedPercent float64  `json:"max_used_percent"`
	MaxUsedMount   string   `json:"max_used_mount,omitempty"`
}

type RawDiskCounters struct {
	Device       string
	Reads        uint64
	ReadSectors  uint64
	Writes       uint64
	WriteSectors uint64
	InProgress   uint64
	IOTicksMs    uint64
}

type FSUsage struct {
	TotalBytes  uint64
	UsedBytes   uint64
	AvailBytes  uint64
	InodesTotal uint64
	InodesUsed  uint64
}

type StorageCollector struct {
	mu           sync.Mutex
	prevDisk     map[string]RawDiskCounters
	prevDiskAt   time.Time
	cachedSum    *StorageTelemetrySummary
	cachedSumAt  time.Time
	statFSFn     func(path string) (FSUsage, error)
	readMountsFn func() (string, error)
	readDiskFn   func() (string, error)
}

func NewStorageCollector() *StorageCollector {
	return &StorageCollector{
		prevDisk:     make(map[string]RawDiskCounters),
		statFSFn:     defaultStatFSUsage,
		readMountsFn: func() (string, error) { b, e := os.ReadFile("/proc/mounts"); return string(b), e },
		readDiskFn:   func() (string, error) { b, e := os.ReadFile("/proc/diskstats"); return string(b), e },
	}
}

func defaultStatFSUsage(path string) (FSUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FSUsage{}, err
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bfree * bsize
	avail := st.Bavail * bsize
	var used uint64
	if total > free {
		used = total - free
	}
	var inodesUsed uint64
	if st.Files > st.Ffree {
		inodesUsed = st.Files - st.Ffree
	}
	return FSUsage{
		TotalBytes:  total,
		UsedBytes:   used,
		AvailBytes:  avail,
		InodesTotal: st.Files,
		InodesUsed:  inodesUsed,
	}, nil
}

func (sc *StorageCollector) Collect() StorageSnapshot {
	now := time.Now().UTC()
	snap := StorageSnapshot{
		CollectedAt: now,
		Filesystems: []FilesystemInfo{},
		Devices:     []DiskDeviceIO{},
	}
	if sc == nil {
		return snap
	}

	if rawMounts, err := sc.readMountsFn(); err == nil {
		parsed := ParseProcMounts(rawMounts)
		for i := range parsed {
			if usage, serr := sc.statFSFn(parsed[i].MountPoint); serr == nil {
				parsed[i].TotalBytes = usage.TotalBytes
				parsed[i].UsedBytes = usage.UsedBytes
				parsed[i].AvailBytes = usage.AvailBytes
				if usage.TotalBytes > 0 {
					parsed[i].UsedPercent = (float64(usage.UsedBytes) / float64(usage.TotalBytes)) * 100.0
				}
				parsed[i].InodesTotal = usage.InodesTotal
				parsed[i].InodesUsed = usage.InodesUsed
				if usage.InodesTotal > 0 {
					parsed[i].InodesPercent = (float64(usage.InodesUsed) / float64(usage.InodesTotal)) * 100.0
				}
			}
		}
		snap.Filesystems = parsed
	}

	if rawDisk, err := sc.readDiskFn(); err == nil {
		snap.Devices = sc.computeDiskDevices(ParseProcDiskStats(rawDisk), now)
	}
	return snap
}

func (sc *StorageCollector) Summary() *StorageTelemetrySummary {
	if sc == nil {
		return nil
	}
	sc.mu.Lock()
	if sc.cachedSum != nil && time.Since(sc.cachedSumAt) < storageSummaryCacheTTL {
		cp := *sc.cachedSum
		cp.ReadOnlyMounts = append([]string(nil), sc.cachedSum.ReadOnlyMounts...)
		sc.mu.Unlock()
		return &cp
	}
	sc.mu.Unlock()

	rawMounts, err := sc.readMountsFn()
	if err != nil {
		return nil
	}
	parsed := ParseProcMounts(rawMounts)
	sum := &StorageTelemetrySummary{
		MountCount: len(parsed),
	}
	for _, m := range parsed {
		if m.ReadOnly {
			sum.ReadOnlyCount++
			if len(sum.ReadOnlyMounts) < 10 {
				sum.ReadOnlyMounts = append(sum.ReadOnlyMounts, m.MountPoint)
			}
		}
		if usage, serr := sc.statFSFn(m.MountPoint); serr == nil && usage.TotalBytes > 0 {
			pct := (float64(usage.UsedBytes) / float64(usage.TotalBytes)) * 100.0
			if pct > sum.MaxUsedPercent {
				sum.MaxUsedPercent = pct
				sum.MaxUsedMount = m.MountPoint
			}
		}
	}

	sc.mu.Lock()
	sc.cachedSum = sum
	sc.cachedSumAt = time.Now()
	cp := *sum
	cp.ReadOnlyMounts = append([]string(nil), sum.ReadOnlyMounts...)
	sc.mu.Unlock()
	return &cp
}

func (sc *StorageCollector) computeDiskDevices(cur []RawDiskCounters, now time.Time) []DiskDeviceIO {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	var dt float64
	if !sc.prevDiskAt.IsZero() {
		dt = now.Sub(sc.prevDiskAt).Seconds()
	}

	out := make([]DiskDeviceIO, 0, len(cur))
	nextPrev := make(map[string]RawDiskCounters, len(cur))
	for _, d := range cur {
		nextPrev[d.Device] = d
		item := DiskDeviceIO{
			Device:          d.Device,
			ReadBytesTotal:  d.ReadSectors * 512,
			WriteBytesTotal: d.WriteSectors * 512,
			IOInProgress:    d.InProgress,
		}
		if prev, ok := sc.prevDisk[d.Device]; ok && dt > 0 {
			if d.ReadSectors >= prev.ReadSectors {
				item.ReadBps = float64(d.ReadSectors-prev.ReadSectors) * 512.0 / dt
			}
			if d.WriteSectors >= prev.WriteSectors {
				item.WriteBps = float64(d.WriteSectors-prev.WriteSectors) * 512.0 / dt
			}
			if d.Reads >= prev.Reads {
				item.ReadIOPS = float64(d.Reads-prev.Reads) / dt
			}
			if d.Writes >= prev.Writes {
				item.WriteIOPS = float64(d.Writes-prev.Writes) / dt
			}
			if d.IOTicksMs >= prev.IOTicksMs {
				util := (float64(d.IOTicksMs-prev.IOTicksMs) / (dt * 1000.0)) * 100.0
				if util > 100.0 {
					util = 100.0
				} else if util < 0 {
					util = 0
				}
				item.UtilPercent = util
			}
		}
		out = append(out, item)
	}
	sc.prevDisk = nextPrev
	sc.prevDiskAt = now
	return out
}

func ParseProcMounts(content string) []FilesystemInfo {
	seen := make(map[string]int)
	out := make([]FilesystemInfo, 0)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dev := decodeMountEscape(fields[0])
		mp := decodeMountEscape(fields[1])
		fsType := fields[2]
		opts := fields[3]
		if ignoredFSTypes[fsType] {
			continue
		}
		if strings.HasPrefix(mp, "/proc") || strings.HasPrefix(mp, "/sys") || strings.HasPrefix(mp, "/dev") {
			continue
		}
		if strings.Contains(mp, "/docker/overlay2") || strings.Contains(mp, "/containers/") {
			continue
		}
		ro := hasROOption(opts)
		item := FilesystemInfo{
			Device:     dev,
			MountPoint: mp,
			FSType:     fsType,
			ReadOnly:   ro,
			Options:    opts,
		}
		if idx, exists := seen[mp]; exists {
			out[idx] = item
		} else {
			seen[mp] = len(out)
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].MountPoint < out[j].MountPoint
	})
	return out
}

func hasROOption(opts string) bool {
	for _, opt := range strings.Split(opts, ",") {
		if strings.TrimSpace(opt) == "ro" {
			return true
		}
	}
	return false
}

func decodeMountEscape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	replacer := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return replacer.Replace(s)
}

func ParseProcDiskStats(content string) []RawDiskCounters {
	var out []RawDiskCounters
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 13 {
			continue
		}
		dev := fields[2]
		if strings.HasPrefix(dev, "loop") || strings.HasPrefix(dev, "ram") || strings.HasPrefix(dev, "sr") || strings.HasPrefix(dev, "fd") {
			continue
		}
		if isPartitionName(dev) {
			continue
		}
		reads, _ := strconv.ParseUint(fields[3], 10, 64)
		rSec, _ := strconv.ParseUint(fields[5], 10, 64)
		writes, _ := strconv.ParseUint(fields[7], 10, 64)
		wSec, _ := strconv.ParseUint(fields[9], 10, 64)
		inProg, _ := strconv.ParseUint(fields[11], 10, 64)
		ioTicks, _ := strconv.ParseUint(fields[12], 10, 64)
		out = append(out, RawDiskCounters{
			Device:       dev,
			Reads:        reads,
			ReadSectors:  rSec,
			Writes:       writes,
			WriteSectors: wSec,
			InProgress:   inProg,
			IOTicksMs:    ioTicks,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Device < out[j].Device
	})
	return out
}
