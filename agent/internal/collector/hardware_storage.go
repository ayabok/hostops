package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	hwStorageSummaryCacheTTL = 60 * time.Second
	hwStorageCollectCacheTTL = 10 * time.Second
	hwStorageCmdTimeout      = 15 * time.Second
	hwStorageMaxSmartDisks   = 64
	hwStorageMaxOutputBytes  = 8 * 1024 * 1024
)

var (
	smartDeviceTypeRe   = regexp.MustCompile(`^[a-zA-Z0-9,+_-]{1,64}$`)
	ssacliSlotRe        = regexp.MustCompile(`(?i)\bin\s+Slot\s+(\d+)\b`)
	ssacliArrayRe       = regexp.MustCompile(`(?i)^Array(?::\s*|\s+)([A-Za-z0-9_-]+)\s*$`)
	ssacliLDRe          = regexp.MustCompile(`(?i)^Logical Drive:\s*(\S+)`)
	ssacliPDRe          = regexp.MustCompile(`(?i)^physicaldrive\s+(\S+)`)
	perccliDriveDetRe   = regexp.MustCompile(`(?i)^Drive\s+/c(\d+)/e(\d+)/s(\d+)\s*-\s*Detailed Information$`)
	leadingIntRe        = regexp.MustCompile(`-?\d+`)
	leadingFloatRe      = regexp.MustCompile(`\d+(?:\.\d+)?`)
	smartScanTextLineRe = regexp.MustCompile(`^(/dev/\S+)\s+(?:-d\s+(\S+))?`)
)

type HardwareStorageTelemetrySummary struct {
	Available               bool   `json:"available"`
	Health                  string `json:"health"` // OK | WARN | CRITICAL | UNKNOWN
	SSACLIAvailable         bool   `json:"ssacli_available"`
	PERCCLIAvailable        bool   `json:"perccli_available"`
	SMARTAvailable          bool   `json:"smart_available"`
	SMARTDActive            bool   `json:"smartd_active"`
	ControllersTotal        int    `json:"controllers_total"`
	ControllersUnhealthy    int    `json:"controllers_unhealthy"`
	LogicalDrivesTotal      int    `json:"logical_drives_total"`
	LogicalDrivesUnhealthy  int    `json:"logical_drives_unhealthy"`
	PhysicalDrivesTotal     int    `json:"physical_drives_total"`
	PhysicalDrivesUnhealthy int    `json:"physical_drives_unhealthy"`
	SMARTDisksTotal         int    `json:"smart_disks_total"`
	SMARTDisksUnhealthy     int    `json:"smart_disks_unhealthy"`
	MaxTemperatureC         *int   `json:"max_temperature_c,omitempty"`
}

type HardwareStorageSnapshot struct {
	Available   bool                             `json:"available"`
	Physical    bool                             `json:"physical_host"`
	VirtType    string                           `json:"virt_type,omitempty"`
	Reason      string                           `json:"reason,omitempty"`
	CollectedAt time.Time                        `json:"collected_at"`
	Health      string                           `json:"health"` // OK | WARN | CRITICAL | UNKNOWN
	Summary     *HardwareStorageTelemetrySummary `json:"summary,omitempty"`
	RAID        RAIDSection                      `json:"raid"`
	SMART       SMARTSection                     `json:"smart"`
}

type RAIDSection struct {
	Available        bool             `json:"available"`
	SSACLIAvailable  bool             `json:"ssacli_available"`
	PERCCLIAvailable bool             `json:"perccli_available"`
	Controllers      []RAIDController `json:"controllers"`
	Errors           []string         `json:"errors,omitempty"`
}

type RAIDController struct {
	Tool             string              `json:"tool"` // "ssacli" | "perccli"
	ID               string              `json:"id"`   // "slot0" | "c0"
	Slot             int                 `json:"slot"`
	Model            string              `json:"model"`
	SerialNumber     string              `json:"serial_number,omitempty"`
	FirmwareVersion  string              `json:"firmware_version,omitempty"`
	ControllerStatus string              `json:"controller_status"`
	CacheStatus      string              `json:"cache_status,omitempty"`
	BatteryStatus    string              `json:"battery_status,omitempty"`
	Health           string              `json:"health"` // OK | WARN | CRITICAL | UNKNOWN
	LogicalDrives    []RAIDLogicalDrive  `json:"logical_drives"`
	PhysicalDrives   []RAIDPhysicalDrive `json:"physical_drives"`
}

type RAIDLogicalDrive struct {
	Array    string `json:"array"`
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Size     string `json:"size"`
	RAID     string `json:"raid_level"`
	Status   string `json:"status"`
	DiskName string `json:"disk_name,omitempty"`
	Health   string `json:"health"` // OK | WARN | CRITICAL | UNKNOWN
}

type RAIDPhysicalDrive struct {
	Array             string `json:"array,omitempty"`
	Location          string `json:"location"`
	DriveType         string `json:"drive_type"`
	Interface         string `json:"interface"`
	MediaType         string `json:"media_type,omitempty"` // HDD | SSD
	Size              string `json:"size"`
	Model             string `json:"model,omitempty"`
	SerialNumber      string `json:"serial_number,omitempty"`
	Firmware          string `json:"firmware,omitempty"`
	Status            string `json:"status"`
	TemperatureC      *int   `json:"temperature_c,omitempty"`
	MaxTemperatureC   *int   `json:"max_temperature_c,omitempty"`
	WearRemainingPct  *int   `json:"wear_remaining_pct,omitempty"`
	MediaErrorCount   *int64 `json:"media_error_count,omitempty"`
	PredictiveFailCnt *int64 `json:"predictive_failure_count,omitempty"`
	SmartAlert        bool   `json:"smart_alert,omitempty"`
	Health            string `json:"health"` // OK | WARN | CRITICAL | UNKNOWN
	perccliDID        string `json:"-"`
}

type SMARTSection struct {
	Available    bool            `json:"available"`
	SmartdBinary bool            `json:"smartd_binary"`
	SmartdActive bool            `json:"smartd_active"`
	SmartctlPath string          `json:"smartctl_path,omitempty"`
	Disks        []SMARTDiskInfo `json:"disks"`
	Errors       []string        `json:"errors,omitempty"`
}

type SMARTAttribute struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Value      int    `json:"value"`
	Worst      int    `json:"worst"`
	Threshold  int    `json:"threshold"`
	Raw        string `json:"raw"`
	WhenFailed string `json:"when_failed,omitempty"`
}

type SMARTDiskInfo struct {
	Device               string           `json:"device"`
	DeviceType           string           `json:"device_type,omitempty"`
	Model                string           `json:"model,omitempty"`
	SerialNumber         string           `json:"serial_number,omitempty"`
	Firmware             string           `json:"firmware,omitempty"`
	Protocol             string           `json:"protocol,omitempty"`
	MediaType            string           `json:"media_type,omitempty"`
	CapacityBytes        uint64           `json:"capacity_bytes,omitempty"`
	SmartPassed          *bool            `json:"smart_passed,omitempty"`
	Health               string           `json:"health"` // OK | WARN | CRITICAL | UNKNOWN
	HealthReason         string           `json:"health_reason,omitempty"`
	TemperatureC         *int             `json:"temperature_c,omitempty"`
	PowerOnHours         *int64           `json:"power_on_hours,omitempty"`
	WearPercentUsed      *int             `json:"wear_percent_used,omitempty"`
	AvailableSparePct    *int             `json:"available_spare_pct,omitempty"`
	MediaErrors          *int64           `json:"media_errors,omitempty"`
	ReallocatedSectors   *int64           `json:"reallocated_sectors,omitempty"`
	PendingSectors       *int64           `json:"pending_sectors,omitempty"`
	UncorrectableSectors *int64           `json:"uncorrectable_sectors,omitempty"`
	ExitStatusBits       int              `json:"exit_status_bits,omitempty"`
	Attributes           []SMARTAttribute `json:"attributes,omitempty"`
}

type HardwareStorageCollector struct {
	ssacliBin      string
	perccliBin     string
	smartdBin      string
	smartctlBin    string
	systemctlBin   string
	smartdConfPath string

	statFn     func(string) (os.FileInfo, error)
	readFileFn func(string) ([]byte, error)
	cmdRunner  func(ctx context.Context, name string, args ...string) ([]byte, int, error)

	execMu     sync.Mutex
	cacheMu    sync.Mutex
	cachedSnap *HardwareStorageSnapshot
	cachedAt   time.Time
	refreshing atomic.Bool
}

func resolveFirstExecutable(candidates ...string) string {
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if strings.Contains(cand, "/") {
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				return cand
			}
		} else {
			if p, err := exec.LookPath(cand); err == nil {
				return p
			}
		}
	}
	return ""
}

func defaultExitCodeCmdRunner(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	stdout := &cappedBuffer{max: hwStorageMaxOutputBytes}
	stderr := &limitedBuffer{max: 4096}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
		errTxt := strings.TrimSpace(stderr.String())
		if errTxt != "" {
			return stdout.buf.Bytes(), exitCode, fmt.Errorf("%w: %s", err, errTxt)
		}
		return stdout.buf.Bytes(), exitCode, err
	}
	if stdout.truncated {
		return stdout.buf.Bytes(), 0, fmt.Errorf("command output exceeded %d bytes", hwStorageMaxOutputBytes)
	}
	return stdout.buf.Bytes(), 0, nil
}

func NewHardwareStorageCollector() *HardwareStorageCollector {
	return &HardwareStorageCollector{
		ssacliBin:      resolveFirstExecutable("/usr/sbin/ssacli", "/usr/bin/ssacli", "/opt/smartstorageadmin/ssacli/bin/ssacli", "ssacli"),
		perccliBin:     resolveFirstExecutable("/opt/MegaRAID/perccli/perccli64", "/opt/MegaRAID/perccli/perccli", "/usr/sbin/perccli64", "/usr/sbin/perccli", "/usr/bin/perccli64", "/usr/bin/perccli", "perccli64", "perccli"),
		smartdBin:      resolveFirstExecutable("/usr/sbin/smartd", "/usr/bin/smartd", "smartd"),
		smartctlBin:    resolveFirstExecutable("/usr/sbin/smartctl", "/usr/bin/smartctl", "smartctl"),
		systemctlBin:   resolveFirstExecutable("/usr/bin/systemctl", "/bin/systemctl", "systemctl"),
		smartdConfPath: "/etc/smartd.conf",
		statFn:         os.Stat,
		readFileFn:     os.ReadFile,
		cmdRunner:      defaultExitCodeCmdRunner,
	}
}

func (c *HardwareStorageCollector) detectPhysicalHost() (bool, string) {
	if c == nil {
		return false, "uninitialized"
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := c.statFn(marker); err == nil {
			return false, "container"
		}
	}
	if rawEnv, err := c.readFileFn("/proc/1/environ"); err == nil {
		if strings.Contains(string(rawEnv), "container=") {
			return false, "container"
		}
	}
	if rawHyp, err := c.readFileFn("/sys/hypervisor/type"); err == nil {
		if t := strings.TrimSpace(string(rawHyp)); t != "" {
			return false, strings.ToLower(t)
		}
	}
	if rawCPU, err := c.readFileFn("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(rawCPU), "\n") {
			low := strings.ToLower(line)
			if strings.HasPrefix(low, "flags") && strings.Contains(low, ":") {
				parts := strings.SplitN(low, ":", 2)
				for _, tok := range strings.Fields(parts[1]) {
					if tok == "hypervisor" {
						return false, "hypervisor"
					}
				}
				break
			}
		}
	}

	readDMI := func(path string) string {
		b, err := c.readFileFn(path)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(string(b)))
	}
	prod := readDMI("/sys/class/dmi/id/product_name")
	sysVendor := readDMI("/sys/class/dmi/id/sys_vendor")
	boardVendor := readDMI("/sys/class/dmi/id/board_vendor")
	combined := prod + " " + sysVendor + " " + boardVendor

	virtTokens := []struct {
		token string
		label string
	}{
		{"vmware", "vmware"},
		{"qemu", "qemu"},
		{"kvm", "kvm"},
		{"virtualbox", "virtualbox"},
		{"innotek", "virtualbox"},
		{"bochs", "bochs"},
		{"xen", "xen"},
		{"hyper-v", "hyper-v"},
		{"parallels", "parallels"},
		{"openstack", "openstack"},
		{"amazon ec2", "amazon-ec2"},
		{"google compute engine", "gce"},
		{"bhyve", "bhyve"},
		{"red hat virtual", "kvm"},
		{"ovirt", "ovirt"},
	}
	for _, vt := range virtTokens {
		if strings.Contains(combined, vt.token) {
			return false, vt.label
		}
	}
	if strings.Contains(sysVendor, "microsoft corporation") && strings.Contains(prod, "virtual machine") {
		return false, "hyper-v"
	}
	return true, ""
}

func (c *HardwareStorageCollector) hasAnyTool() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.ssacliBin) != "" ||
		strings.TrimSpace(c.perccliBin) != "" ||
		strings.TrimSpace(c.smartdBin) != "" ||
		strings.TrimSpace(c.smartctlBin) != ""
}

func cloneHwStorageSnapshot(s *HardwareStorageSnapshot) *HardwareStorageSnapshot {
	if s == nil {
		return nil
	}
	cp := *s
	if s.Summary != nil {
		sumCopy := *s.Summary
		if s.Summary.MaxTemperatureC != nil {
			v := *s.Summary.MaxTemperatureC
			sumCopy.MaxTemperatureC = &v
		}
		cp.Summary = &sumCopy
	}
	cp.RAID.Controllers = make([]RAIDController, len(s.RAID.Controllers))
	for i, ctrl := range s.RAID.Controllers {
		ctrlCopy := ctrl
		ctrlCopy.LogicalDrives = append([]RAIDLogicalDrive(nil), ctrl.LogicalDrives...)
		ctrlCopy.PhysicalDrives = append([]RAIDPhysicalDrive(nil), ctrl.PhysicalDrives...)
		cp.RAID.Controllers[i] = ctrlCopy
	}
	cp.RAID.Errors = append([]string(nil), s.RAID.Errors...)
	cp.SMART.Disks = make([]SMARTDiskInfo, len(s.SMART.Disks))
	for i, d := range s.SMART.Disks {
		dCopy := d
		dCopy.Attributes = append([]SMARTAttribute(nil), d.Attributes...)
		cp.SMART.Disks[i] = dCopy
	}
	cp.SMART.Errors = append([]string(nil), s.SMART.Errors...)
	return &cp
}

// Summary returns a non-blocking cached telemetry summary (60s TTL), or nil on VMs / hosts without tools.
func (c *HardwareStorageCollector) Summary(ctx context.Context) *HardwareStorageTelemetrySummary {
	isPhys, _ := c.detectPhysicalHost()
	if !isPhys || !c.hasAnyTool() {
		c.cacheMu.Lock()
		c.cachedSnap = nil
		c.cachedAt = time.Time{}
		c.cacheMu.Unlock()
		return nil
	}

	c.cacheMu.Lock()
	var cachedCopy *HardwareStorageTelemetrySummary
	fresh := false
	if c.cachedSnap != nil && c.cachedSnap.Summary != nil {
		sum := *c.cachedSnap.Summary
		if c.cachedSnap.Summary.MaxTemperatureC != nil {
			t := *c.cachedSnap.Summary.MaxTemperatureC
			sum.MaxTemperatureC = &t
		}
		cachedCopy = &sum
		fresh = time.Since(c.cachedAt) < hwStorageSummaryCacheTTL
	}
	c.cacheMu.Unlock()

	if fresh && cachedCopy != nil {
		return cachedCopy
	}

	if c.refreshing.CompareAndSwap(false, true) {
		go func() {
			defer c.refreshing.Store(false)
			bgCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			snap := c.collectFresh(bgCtx)
			c.cacheMu.Lock()
			c.cachedSnap = cloneHwStorageSnapshot(&snap)
			c.cachedAt = time.Now()
			c.cacheMu.Unlock()
		}()
	}

	if cachedCopy != nil {
		return cachedCopy
	}
	return &HardwareStorageTelemetrySummary{
		Available:        true,
		Health:           "UNKNOWN",
		SSACLIAvailable:  strings.TrimSpace(c.ssacliBin) != "",
		PERCCLIAvailable: strings.TrimSpace(c.perccliBin) != "",
		SMARTAvailable:   strings.TrimSpace(c.smartdBin) != "" || strings.TrimSpace(c.smartctlBin) != "",
	}
}

func (c *HardwareStorageCollector) Collect(ctx context.Context, refresh bool) HardwareStorageSnapshot {
	now := time.Now().UTC()
	isPhys, virtType := c.detectPhysicalHost()
	if !isPhys {
		return HardwareStorageSnapshot{
			Available:   false,
			Physical:    false,
			VirtType:    virtType,
			Reason:      fmt.Sprintf("virtualized environment detected (%s); physical host tools disabled", virtType),
			CollectedAt: now,
			Health:      "UNKNOWN",
			RAID:        RAIDSection{Controllers: []RAIDController{}},
			SMART:       SMARTSection{Disks: []SMARTDiskInfo{}},
		}
	}
	if !c.hasAnyTool() {
		return HardwareStorageSnapshot{
			Available:   false,
			Physical:    true,
			Reason:      "neither ssacli, perccli, nor smartd is installed",
			CollectedAt: now,
			Health:      "UNKNOWN",
			RAID:        RAIDSection{Controllers: []RAIDController{}},
			SMART:       SMARTSection{Disks: []SMARTDiskInfo{}},
		}
	}

	if !refresh {
		c.cacheMu.Lock()
		if c.cachedSnap != nil && time.Since(c.cachedAt) < hwStorageCollectCacheTTL {
			cp := cloneHwStorageSnapshot(c.cachedSnap)
			c.cacheMu.Unlock()
			return *cp
		}
		c.cacheMu.Unlock()
	}

	snap := c.collectFresh(ctx)
	c.cacheMu.Lock()
	c.cachedSnap = cloneHwStorageSnapshot(&snap)
	c.cachedAt = time.Now()
	c.cacheMu.Unlock()
	return snap
}

func (c *HardwareStorageCollector) collectFresh(ctx context.Context) HardwareStorageSnapshot {
	c.execMu.Lock()
	defer c.execMu.Unlock()

	now := time.Now().UTC()
	hasSSACLI := strings.TrimSpace(c.ssacliBin) != ""
	hasPERCCLI := strings.TrimSpace(c.perccliBin) != ""
	hasSMARTD := strings.TrimSpace(c.smartdBin) != ""
	hasSMARTCTL := strings.TrimSpace(c.smartctlBin) != ""
	hasSMART := hasSMARTD || hasSMARTCTL

	snap := HardwareStorageSnapshot{
		Available:   true,
		Physical:    true,
		CollectedAt: now,
		Health:      "UNKNOWN",
		RAID: RAIDSection{
			Available:        hasSSACLI || hasPERCCLI,
			SSACLIAvailable:  hasSSACLI,
			PERCCLIAvailable: hasPERCCLI,
			Controllers:      []RAIDController{},
		},
		SMART: SMARTSection{
			Available:    hasSMART,
			SmartdBinary: hasSMARTD,
			SmartctlPath: c.smartctlBin,
			Disks:        []SMARTDiskInfo{},
		},
	}

	if hasSSACLI {
		ctrls, errs := c.collectSSACLI(ctx)
		snap.RAID.Controllers = append(snap.RAID.Controllers, ctrls...)
		snap.RAID.Errors = append(snap.RAID.Errors, errs...)
	}
	if hasPERCCLI {
		ctrls, errs := c.collectPERCCLI(ctx)
		snap.RAID.Controllers = append(snap.RAID.Controllers, ctrls...)
		snap.RAID.Errors = append(snap.RAID.Errors, errs...)
	}
	if hasSMART {
		snap.SMART = c.collectSMART(ctx, snap.RAID.Controllers)
	}

	summary := buildHardwareStorageSummary(&snap)
	snap.Health = summary.Health
	snap.Summary = summary
	return snap
}

func maxHealth(a, b string) string {
	rank := func(h string) int {
		switch strings.ToUpper(strings.TrimSpace(h)) {
		case "CRITICAL":
			return 4
		case "WARN":
			return 3
		case "OK":
			return 2
		default:
			return 1
		}
	}
	if rank(b) > rank(a) {
		return strings.ToUpper(strings.TrimSpace(b))
	}
	if a == "" {
		return "UNKNOWN"
	}
	return strings.ToUpper(strings.TrimSpace(a))
}

func isUnhealthyHealth(h string) bool {
	u := strings.ToUpper(strings.TrimSpace(h))
	return u == "WARN" || u == "CRITICAL"
}

func buildHardwareStorageSummary(snap *HardwareStorageSnapshot) *HardwareStorageTelemetrySummary {
	sum := &HardwareStorageTelemetrySummary{
		Available:        snap.Available,
		Health:           "UNKNOWN",
		SSACLIAvailable:  snap.RAID.SSACLIAvailable,
		PERCCLIAvailable: snap.RAID.PERCCLIAvailable,
		SMARTAvailable:   snap.SMART.Available,
		SMARTDActive:     snap.SMART.SmartdActive,
	}

	overall := "UNKNOWN"
	var maxTemp *int
	updateMaxTemp := func(t *int) {
		if t == nil {
			return
		}
		if maxTemp == nil || *t > *maxTemp {
			v := *t
			maxTemp = &v
		}
	}

	for _, ctrl := range snap.RAID.Controllers {
		sum.ControllersTotal++
		if isUnhealthyHealth(ctrl.Health) {
			sum.ControllersUnhealthy++
		}
		overall = maxHealth(overall, ctrl.Health)
		for _, ld := range ctrl.LogicalDrives {
			sum.LogicalDrivesTotal++
			if isUnhealthyHealth(ld.Health) {
				sum.LogicalDrivesUnhealthy++
			}
			overall = maxHealth(overall, ld.Health)
		}
		for _, pd := range ctrl.PhysicalDrives {
			sum.PhysicalDrivesTotal++
			if isUnhealthyHealth(pd.Health) {
				sum.PhysicalDrivesUnhealthy++
			}
			overall = maxHealth(overall, pd.Health)
			updateMaxTemp(pd.TemperatureC)
		}
	}

	for _, disk := range snap.SMART.Disks {
		sum.SMARTDisksTotal++
		if isUnhealthyHealth(disk.Health) {
			sum.SMARTDisksUnhealthy++
		}
		overall = maxHealth(overall, disk.Health)
		updateMaxTemp(disk.TemperatureC)
	}

	if overall == "UNKNOWN" && (len(snap.RAID.Errors) > 0 || len(snap.SMART.Errors) > 0) {
		overall = "WARN"
	} else if len(snap.RAID.Errors) > 0 || len(snap.SMART.Errors) > 0 {
		overall = maxHealth(overall, "WARN")
	}

	sum.Health = overall
	sum.MaxTemperatureC = maxTemp
	return sum
}

// ---------- ssacli ----------

func classifySSACLIHealth(status string) string {
	low := strings.ToLower(strings.TrimSpace(status))
	if low == "" {
		return "UNKNOWN"
	}
	if low == "ok" || low == "not configured" || strings.HasPrefix(low, "ok ") || strings.HasPrefix(low, "ok,") {
		return "OK"
	}
	// Check predictive/warning states before generic "fail" substring so "Predictive Failure" maps to WARN.
	for _, warn := range []string{"predictive", "rebuild", "recover", "interim", "transform", "temporarily", "recharg", "degrad", "warn", "erase"} {
		if strings.Contains(low, warn) {
			return "WARN"
		}
	}
	for _, crit := range []string{"fail", "offline", "bad", "missing", "disabled permanently", "not available"} {
		if strings.Contains(low, crit) {
			return "CRITICAL"
		}
	}
	return "WARN"
}

func parseIntPtr(raw string) *int {
	m := leadingIntRe.FindString(strings.TrimSpace(raw))
	if m == "" {
		return nil
	}
	v, err := strconv.Atoi(m)
	if err != nil {
		return nil
	}
	return &v
}

func parseWearPct(raw string) *int {
	m := leadingFloatRe.FindString(strings.TrimSpace(raw))
	if m == "" {
		return nil
	}
	f, err := strconv.ParseFloat(m, 64)
	if err != nil {
		return nil
	}
	v := int(f)
	if v < 0 {
		v = 0
	} else if v > 100 {
		v = 100
	}
	return &v
}

func ParseSSACLIStatus(raw string) []RAIDController {
	var ctrls []RAIDController
	var cur *RAIDController

	flush := func() {
		if cur != nil {
			h := classifySSACLIHealth(cur.ControllerStatus)
			if cur.CacheStatus != "" {
				h = maxHealth(h, classifySSACLIHealth(cur.CacheStatus))
			}
			if cur.BatteryStatus != "" {
				h = maxHealth(h, classifySSACLIHealth(cur.BatteryStatus))
			}
			cur.Health = h
			ctrls = append(ctrls, *cur)
			cur = nil
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := ssacliSlotRe.FindStringSubmatch(trimmed); len(m) == 2 {
			flush()
			slot, _ := strconv.Atoi(m[1])
			model := strings.TrimSpace(ssacliSlotRe.ReplaceAllString(trimmed, ""))
			cur = &RAIDController{
				Tool:           "ssacli",
				ID:             fmt.Sprintf("slot%d", slot),
				Slot:           slot,
				Model:          model,
				Health:         "UNKNOWN",
				LogicalDrives:  []RAIDLogicalDrive{},
				PhysicalDrives: []RAIDPhysicalDrive{},
			}
			continue
		}
		if cur == nil {
			continue
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch {
		case key == "controller status":
			cur.ControllerStatus = val
		case strings.Contains(key, "cache status"):
			cur.CacheStatus = val
		case strings.Contains(key, "battery") || strings.Contains(key, "capacitor"):
			cur.BatteryStatus = val
		case key == "serial number":
			cur.SerialNumber = val
		case key == "firmware version":
			cur.FirmwareVersion = val
		}
	}
	flush()
	return ctrls
}

func ParseSSACLIConfigDetail(raw string, base RAIDController) RAIDController {
	ctrl := base
	if ctrl.Tool == "" {
		ctrl.Tool = "ssacli"
	}
	if ctrl.LogicalDrives == nil {
		ctrl.LogicalDrives = []RAIDLogicalDrive{}
	}
	if ctrl.PhysicalDrives == nil {
		ctrl.PhysicalDrives = []RAIDPhysicalDrive{}
	}

	type sectionKind int
	const (
		secCtrl sectionKind = iota
		secArray
		secLD
		secPD
	)
	curSec := secCtrl
	curArray := ""
	var curLD *RAIDLogicalDrive
	var curPD *RAIDPhysicalDrive

	flushLD := func() {
		if curLD != nil {
			curLD.Health = classifySSACLIHealth(curLD.Status)
			ctrl.LogicalDrives = append(ctrl.LogicalDrives, *curLD)
			curLD = nil
		}
	}
	flushPD := func() {
		if curPD != nil {
			if curPD.Status == "" && curPD.Model == "" && curPD.Size == "" && curPD.Interface == "" {
				curPD = nil
				return
			}
			if curPD.MediaType == "" {
				lowIf := strings.ToLower(curPD.Interface + " " + curPD.Model)
				if strings.Contains(lowIf, "solid state") || strings.Contains(lowIf, "ssd") || strings.Contains(lowIf, "nvme") {
					curPD.MediaType = "SSD"
				} else if curPD.Interface != "" {
					curPD.MediaType = "HDD"
				}
			}
			curPD.Health = classifySSACLIHealth(curPD.Status)
			if curPD.TemperatureC != nil && *curPD.TemperatureC >= 60 {
				curPD.Health = maxHealth(curPD.Health, "WARN")
			}
			if curPD.WearRemainingPct != nil && *curPD.WearRemainingPct <= 10 {
				curPD.Health = maxHealth(curPD.Health, "WARN")
			}
			ctrl.PhysicalDrives = append(ctrl.PhysicalDrives, *curPD)
			curPD = nil
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if ssacliSlotRe.MatchString(trimmed) {
			flushLD()
			flushPD()
			curSec = secCtrl
			if ctrl.Model == "" {
				ctrl.Model = strings.TrimSpace(ssacliSlotRe.ReplaceAllString(trimmed, ""))
			}
			continue
		}
		if strings.EqualFold(trimmed, "unassigned") {
			flushLD()
			flushPD()
			curSec = secArray
			curArray = "Unassigned"
			continue
		}
		if m := ssacliArrayRe.FindStringSubmatch(trimmed); len(m) == 2 {
			flushLD()
			flushPD()
			curSec = secArray
			curArray = "Array " + m[1]
			continue
		}
		if m := ssacliLDRe.FindStringSubmatch(trimmed); len(m) == 2 {
			flushLD()
			flushPD()
			curSec = secLD
			curLD = &RAIDLogicalDrive{
				Array: curArray,
				ID:    "LD " + m[1],
			}
			continue
		}
		if m := ssacliPDRe.FindStringSubmatch(trimmed); len(m) == 2 {
			// Skip one-line parenthetical references (e.g. "physicaldrive 1I:1:1 (port 1I:box 1:bay 1, SAS, 146 GB, OK)")
			// that appear in controller headers or Mirror Group summaries.
			if strings.Contains(trimmed, "(") {
				continue
			}
			flushLD()
			flushPD()
			curSec = secPD
			curPD = &RAIDPhysicalDrive{
				Array:    curArray,
				Location: m[1],
			}
			continue
		}

		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch curSec {
		case secCtrl:
			switch {
			case key == "serial number" && ctrl.SerialNumber == "":
				ctrl.SerialNumber = val
			case key == "firmware version" && ctrl.FirmwareVersion == "":
				ctrl.FirmwareVersion = val
			case key == "controller status" && ctrl.ControllerStatus == "":
				ctrl.ControllerStatus = val
			case strings.Contains(key, "cache status") && ctrl.CacheStatus == "":
				ctrl.CacheStatus = val
			case (strings.Contains(key, "battery") || strings.Contains(key, "capacitor")) && ctrl.BatteryStatus == "":
				ctrl.BatteryStatus = val
			}
		case secLD:
			if curLD == nil {
				continue
			}
			switch key {
			case "size":
				curLD.Size = val
			case "fault tolerance":
				curLD.RAID = val
			case "status":
				curLD.Status = val
			case "disk name":
				curLD.DiskName = val
			}
		case secPD:
			if curPD == nil {
				continue
			}
			switch key {
			case "drive type":
				curPD.DriveType = val
			case "interface type":
				curPD.Interface = val
			case "size":
				curPD.Size = val
			case "model":
				curPD.Model = val
			case "serial number":
				curPD.SerialNumber = val
			case "firmware revision":
				curPD.Firmware = val
			case "status":
				curPD.Status = val
			case "current temperature (c)":
				curPD.TemperatureC = parseIntPtr(val)
			case "maximum temperature (c)":
				curPD.MaxTemperatureC = parseIntPtr(val)
			case "usage remaining":
				curPD.WearRemainingPct = parseWearPct(val)
			}
		}
	}
	flushLD()
	flushPD()
	ctrl.PhysicalDrives = dedupeSSACLIPhysicalDrives(ctrl.PhysicalDrives)

	h := classifySSACLIHealth(ctrl.ControllerStatus)
	if ctrl.CacheStatus != "" {
		h = maxHealth(h, classifySSACLIHealth(ctrl.CacheStatus))
	}
	if ctrl.BatteryStatus != "" {
		h = maxHealth(h, classifySSACLIHealth(ctrl.BatteryStatus))
	}
	for _, ld := range ctrl.LogicalDrives {
		h = maxHealth(h, ld.Health)
	}
	for _, pd := range ctrl.PhysicalDrives {
		h = maxHealth(h, pd.Health)
	}
	ctrl.Health = h
	return ctrl
}

func ssacliPDDetailScore(pd RAIDPhysicalDrive) int {
	score := 0
	if pd.Status != "" {
		score += 4
	}
	if pd.Model != "" {
		score += 2
	}
	if pd.Size != "" {
		score++
	}
	if pd.Interface != "" {
		score++
	}
	if pd.SerialNumber != "" {
		score++
	}
	return score
}

func dedupeSSACLIPhysicalDrives(pds []RAIDPhysicalDrive) []RAIDPhysicalDrive {
	if len(pds) <= 1 {
		return pds
	}
	idxByLoc := make(map[string]int, len(pds))
	out := make([]RAIDPhysicalDrive, 0, len(pds))
	for _, pd := range pds {
		key := strings.TrimSpace(pd.Location)
		if key == "" {
			out = append(out, pd)
			continue
		}
		if existingIdx, ok := idxByLoc[key]; ok {
			if ssacliPDDetailScore(pd) > ssacliPDDetailScore(out[existingIdx]) {
				out[existingIdx] = pd
			}
			continue
		}
		idxByLoc[key] = len(out)
		out = append(out, pd)
	}
	return out
}

func (c *HardwareStorageCollector) collectSSACLI(ctx context.Context) ([]RAIDController, []string) {
	var errs []string
	reqCtx, cancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
	defer cancel()

	rawStatus, _, err := c.cmdRunner(reqCtx, c.ssacliBin, "ctrl", "all", "show", "status")
	if err != nil && len(strings.TrimSpace(string(rawStatus))) == 0 {
		return nil, []string{fmt.Sprintf("ssacli status failed: %v", err)}
	}
	ctrls := ParseSSACLIStatus(string(rawStatus))
	if len(ctrls) == 0 {
		if err != nil {
			return nil, []string{fmt.Sprintf("ssacli status returned no controllers: %v", err)}
		}
		return nil, nil
	}

	out := make([]RAIDController, 0, len(ctrls))
	for _, ctrl := range ctrls {
		if ctrl.Slot < 0 {
			out = append(out, ctrl)
			continue
		}
		dCtx, dCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
		rawDetail, _, dErr := c.cmdRunner(dCtx, c.ssacliBin, "ctrl", fmt.Sprintf("slot=%d", ctrl.Slot), "show", "config", "detail")
		dCancel()
		if dErr != nil && len(strings.TrimSpace(string(rawDetail))) == 0 {
			errs = append(errs, fmt.Sprintf("ssacli slot %d detail failed: %v", ctrl.Slot, dErr))
			out = append(out, ctrl)
			continue
		}
		out = append(out, ParseSSACLIConfigDetail(string(rawDetail), ctrl))
	}
	return out, errs
}

// ---------- perccli ----------

func jsonAnyToString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func jsonAnyToInt64Ptr(v any) *int64 {
	s := jsonAnyToString(v)
	if s == "" || s == "-" || strings.EqualFold(s, "n/a") {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func classifyPERCCLIControllerHealth(status string) string {
	low := strings.ToLower(strings.TrimSpace(status))
	switch {
	case low == "":
		return "UNKNOWN"
	case low == "optimal" || low == "ok":
		return "OK"
	case strings.Contains(low, "fail") || strings.Contains(low, "offline") || strings.Contains(low, "fault"):
		return "CRITICAL"
	case strings.Contains(low, "attention") || strings.Contains(low, "degrad") || strings.Contains(low, "warn") || strings.Contains(low, "recharg"):
		return "WARN"
	default:
		return "WARN"
	}
}

func classifyPERCCLIVDHealth(state string) string {
	low := strings.ToLower(strings.TrimSpace(state))
	switch low {
	case "":
		return "UNKNOWN"
	case "optl", "optimal", "ok":
		return "OK"
	case "dgrd", "pdgd", "rec", "degraded", "partially degraded":
		return "WARN"
	case "ofln", "offline", "failed":
		return "CRITICAL"
	default:
		if strings.Contains(low, "fail") || strings.Contains(low, "off") {
			return "CRITICAL"
		}
		return "WARN"
	}
}

func classifyPERCCLIPDHealth(state string, smartAlert bool, predFail, mediaErr *int64, temp *int) string {
	low := strings.ToLower(strings.TrimSpace(state))
	h := "UNKNOWN"
	switch low {
	case "onln", "ugood", "dhs", "ghs", "jbod", "online":
		h = "OK"
	case "rbld", "copyback", "shield", "rebuilding":
		h = "WARN"
	case "failed", "ubad", "offln", "offline", "missing":
		h = "CRITICAL"
	default:
		if strings.Contains(low, "fail") || strings.Contains(low, "bad") || strings.Contains(low, "off") {
			h = "CRITICAL"
		} else if low != "" {
			h = "WARN"
		}
	}
	if smartAlert {
		h = maxHealth(h, "WARN")
	}
	if predFail != nil && *predFail > 0 {
		h = maxHealth(h, "WARN")
	}
	if mediaErr != nil && *mediaErr > 0 {
		h = maxHealth(h, "WARN")
	}
	if temp != nil && *temp >= 60 {
		h = maxHealth(h, "WARN")
	}
	return h
}

type perccliEnvelope struct {
	Controllers []struct {
		CommandStatus struct {
			Controller int    `json:"Controller"`
			Status     string `json:"Status"`
		} `json:"Command Status"`
		ResponseData json.RawMessage `json:"Response Data"`
	} `json:"Controllers"`
}

type perccliStatusObj struct {
	ControllerStatus string `json:"Controller Status"`
	CacheStatus      string `json:"Cache Status"`
	MemoryErrors     any    `json:"Memory Uncorrectable Errors"`
	BBUStatus        string `json:"BBU Status"`
	CacheVaultStatus string `json:"CacheVault Status"`
}

type perccliCallResponse struct {
	Basics struct {
		Controller   int    `json:"Controller"`
		Model        string `json:"Model"`
		SerialNumber string `json:"Serial Number"`
	} `json:"Basics"`
	Version struct {
		FirmwareVersion string `json:"Firmware Version"`
	} `json:"Version"`
	ProductName      string          `json:"Product Name"`
	SerialNumberFlat string          `json:"Serial Number"`
	FWVersionFlat    string          `json:"FW Version"`
	CtrlStatusFlat   string          `json:"Controller Status"`
	CacheStatusFlat  string          `json:"Cache Status"`
	StatusRaw        json.RawMessage `json:"Status"`
	CachevaultInfo   []struct {
		Model string `json:"Model"`
		State string `json:"State"`
		Temp  string `json:"Temp"`
	} `json:"Cachevault_Info"`
	BBUInfo []struct {
		Model string `json:"Model"`
		State string `json:"State"`
		Temp  string `json:"Temp"`
	} `json:"BBU_Info"`
	VDList []struct {
		DGVD  string `json:"DG/VD"`
		Type  string `json:"TYPE"`
		State string `json:"State"`
		Size  string `json:"Size"`
		Name  string `json:"Name"`
	} `json:"VD LIST"`
	PDList []struct {
		EIDSlt string `json:"EID:Slt"`
		DID    any    `json:"DID"`
		State  string `json:"State"`
		DG     any    `json:"DG"`
		Size   string `json:"Size"`
		Intf   string `json:"Intf"`
		Med    string `json:"Med"`
		Model  string `json:"Model"`
	} `json:"PD LIST"`
}

func ParsePERCCLIShowJSON(raw []byte) ([]RAIDController, error) {
	var env perccliEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	out := make([]RAIDController, 0, len(env.Controllers))
	for _, entry := range env.Controllers {
		if len(entry.ResponseData) == 0 {
			continue
		}
		var rd perccliCallResponse
		if err := json.Unmarshal(entry.ResponseData, &rd); err != nil {
			continue
		}

		var stObj perccliStatusObj
		var statusStr string
		if trimmedSt := strings.TrimSpace(string(rd.StatusRaw)); trimmedSt != "" {
			if strings.HasPrefix(trimmedSt, "{") {
				_ = json.Unmarshal(rd.StatusRaw, &stObj)
			} else if strings.HasPrefix(trimmedSt, `"`) {
				_ = json.Unmarshal(rd.StatusRaw, &statusStr)
			}
		}

		slot := rd.Basics.Controller
		if slot == 0 && entry.CommandStatus.Controller != 0 {
			slot = entry.CommandStatus.Controller
		}
		model := strings.TrimSpace(rd.Basics.Model)
		if model == "" {
			model = strings.TrimSpace(rd.ProductName)
		}
		serial := strings.TrimSpace(rd.Basics.SerialNumber)
		if serial == "" {
			serial = strings.TrimSpace(rd.SerialNumberFlat)
		}
		fw := strings.TrimSpace(rd.Version.FirmwareVersion)
		if fw == "" {
			fw = strings.TrimSpace(rd.FWVersionFlat)
		}
		ctrlStatus := strings.TrimSpace(stObj.ControllerStatus)
		if ctrlStatus == "" {
			ctrlStatus = strings.TrimSpace(rd.CtrlStatusFlat)
		}
		if ctrlStatus == "" {
			ctrlStatus = strings.TrimSpace(statusStr)
		}
		cacheStatus := strings.TrimSpace(stObj.CacheStatus)
		if cacheStatus == "" {
			cacheStatus = strings.TrimSpace(rd.CacheStatusFlat)
		}
		battery := strings.TrimSpace(stObj.CacheVaultStatus)
		if battery == "" {
			battery = strings.TrimSpace(stObj.BBUStatus)
		}
		if battery == "" && len(rd.CachevaultInfo) > 0 {
			battery = strings.TrimSpace(rd.CachevaultInfo[0].State)
		}
		if battery == "" && len(rd.BBUInfo) > 0 {
			battery = strings.TrimSpace(rd.BBUInfo[0].State)
		}

		ctrl := RAIDController{
			Tool:             "perccli",
			ID:               fmt.Sprintf("c%d", slot),
			Slot:             slot,
			Model:            model,
			SerialNumber:     serial,
			FirmwareVersion:  fw,
			ControllerStatus: ctrlStatus,
			CacheStatus:      cacheStatus,
			BatteryStatus:    battery,
			LogicalDrives:    make([]RAIDLogicalDrive, 0, len(rd.VDList)),
			PhysicalDrives:   make([]RAIDPhysicalDrive, 0, len(rd.PDList)),
		}

		for _, vd := range rd.VDList {
			arr := ""
			if parts := strings.SplitN(strings.TrimSpace(vd.DGVD), "/", 2); len(parts) == 2 && parts[0] != "" {
				arr = "DG " + parts[0]
			}
			ctrl.LogicalDrives = append(ctrl.LogicalDrives, RAIDLogicalDrive{
				Array:  arr,
				ID:     strings.TrimSpace(vd.DGVD),
				Name:   strings.TrimSpace(vd.Name),
				Size:   strings.TrimSpace(vd.Size),
				RAID:   strings.TrimSpace(vd.Type),
				Status: strings.TrimSpace(vd.State),
				Health: classifyPERCCLIVDHealth(vd.State),
			})
		}

		for _, pd := range rd.PDList {
			dgStr := jsonAnyToString(pd.DG)
			arr := "Unassigned"
			driveType := "Data Drive"
			if dgStr != "" && dgStr != "-" {
				arr = "DG " + dgStr
			} else if strings.EqualFold(pd.State, "GHS") || strings.EqualFold(pd.State, "DHS") {
				driveType = "Hot Spare"
			} else if strings.EqualFold(pd.State, "UGood") || strings.EqualFold(pd.State, "UBad") {
				driveType = "Unconfigured"
			}
			if strings.EqualFold(pd.State, "GHS") {
				driveType = "Global Hot Spare"
			} else if strings.EqualFold(pd.State, "DHS") {
				driveType = "Dedicated Hot Spare"
			}
			ctrl.PhysicalDrives = append(ctrl.PhysicalDrives, RAIDPhysicalDrive{
				Array:      arr,
				Location:   strings.TrimSpace(pd.EIDSlt),
				DriveType:  driveType,
				Interface:  strings.TrimSpace(pd.Intf),
				MediaType:  strings.ToUpper(strings.TrimSpace(pd.Med)),
				Size:       strings.TrimSpace(pd.Size),
				Model:      strings.TrimSpace(pd.Model),
				Status:     strings.TrimSpace(pd.State),
				Health:     classifyPERCCLIPDHealth(pd.State, false, nil, nil, nil),
				perccliDID: jsonAnyToString(pd.DID),
			})
		}

		ctrl.Health = recomputePERCCLIControllerHealth(&ctrl)
		out = append(out, ctrl)
	}
	return out, nil
}

func recomputePERCCLIControllerHealth(ctrl *RAIDController) string {
	h := classifyPERCCLIControllerHealth(ctrl.ControllerStatus)
	if ctrl.BatteryStatus != "" {
		h = maxHealth(h, classifyPERCCLIControllerHealth(ctrl.BatteryStatus))
	}
	for _, ld := range ctrl.LogicalDrives {
		h = maxHealth(h, ld.Health)
	}
	for _, pd := range ctrl.PhysicalDrives {
		h = maxHealth(h, pd.Health)
	}
	return h
}

type perccliDriveDetail struct {
	SerialNumber     string
	Firmware         string
	Model            string
	TemperatureC     *int
	MediaErrorCount  *int64
	PredictiveFail   *int64
	SmartAlert       bool
	WearRemainingPct *int
}

func ParsePERCCLIPDDetailJSON(raw []byte) (map[string]perccliDriveDetail, error) {
	var env perccliEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	details := make(map[string]perccliDriveDetail)
	for _, entry := range env.Controllers {
		if len(entry.ResponseData) == 0 {
			continue
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(entry.ResponseData, &top); err != nil {
			continue
		}
		for k, v := range top {
			m := perccliDriveDetRe.FindStringSubmatch(k)
			if len(m) != 4 {
				continue
			}
			key := fmt.Sprintf("%s:%s:%s", m[1], m[2], m[3]) // ctrl:eid:slt
			var sub map[string]json.RawMessage
			if err := json.Unmarshal(v, &sub); err != nil {
				continue
			}
			var det perccliDriveDetail
			for subK, subV := range sub {
				lowSub := strings.ToLower(subK)
				var kv map[string]any
				if err := json.Unmarshal(subV, &kv); err != nil {
					continue
				}
				if strings.HasSuffix(lowSub, " state") {
					if v, ok := kv["Media Error Count"]; ok {
						det.MediaErrorCount = jsonAnyToInt64Ptr(v)
					}
					if v, ok := kv["Predictive Failure Count"]; ok {
						det.PredictiveFail = jsonAnyToInt64Ptr(v)
					}
					if v, ok := kv["Drive Temperature"]; ok {
						det.TemperatureC = parseIntPtr(jsonAnyToString(v))
					}
					if v, ok := kv["S.M.A.R.T alert flagged by drive"]; ok {
						det.SmartAlert = strings.EqualFold(jsonAnyToString(v), "yes")
					}
					if v, ok := kv["Media Wearout Indicator"]; ok {
						det.WearRemainingPct = parseWearPct(jsonAnyToString(v))
					} else if v, ok := kv["Drive Life Remaining"]; ok {
						det.WearRemainingPct = parseWearPct(jsonAnyToString(v))
					}
				} else if strings.Contains(lowSub, "device attributes") {
					if v, ok := kv["SN"]; ok {
						det.SerialNumber = jsonAnyToString(v)
					}
					if v, ok := kv["Firmware Revision"]; ok {
						det.Firmware = jsonAnyToString(v)
					}
					if v, ok := kv["Model Number"]; ok {
						det.Model = jsonAnyToString(v)
					}
				}
			}
			details[key] = det
		}
	}
	return details, nil
}

func (c *HardwareStorageCollector) collectPERCCLI(ctx context.Context) ([]RAIDController, []string) {
	var errs []string
	reqCtx, cancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
	defer cancel()

	rawShow, _, err := c.cmdRunner(reqCtx, c.perccliBin, "/call", "show", "all", "J")
	var ctrls []RAIDController
	var parseErr error
	if err == nil || len(strings.TrimSpace(string(rawShow))) > 0 {
		ctrls, parseErr = ParsePERCCLIShowJSON(rawShow)
	}
	if len(ctrls) == 0 {
		fbCtx, fbCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
		rawFB, _, fbErr := c.cmdRunner(fbCtx, c.perccliBin, "/call", "show", "J")
		fbCancel()
		if fbErr != nil && len(strings.TrimSpace(string(rawFB))) == 0 {
			if err != nil && len(strings.TrimSpace(string(rawShow))) == 0 {
				return nil, []string{fmt.Sprintf("perccli /call show all J failed: %v", err)}
			}
			if parseErr != nil {
				return nil, []string{fmt.Sprintf("perccli JSON parse failed: %v", parseErr)}
			}
			return nil, nil
		}
		fbCtrls, fbParseErr := ParsePERCCLIShowJSON(rawFB)
		if fbParseErr != nil {
			if parseErr != nil {
				return nil, []string{fmt.Sprintf("perccli JSON parse failed: %v", fbParseErr)}
			}
			return nil, []string{fmt.Sprintf("perccli JSON parse failed: %v", fbParseErr)}
		}
		ctrls = fbCtrls
	}
	if len(ctrls) == 0 {
		return nil, nil
	}

	dCtx, dCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
	defer dCancel()
	rawDet, _, _ := c.cmdRunner(dCtx, c.perccliBin, "/call/eall/sall", "show", "all", "J")
	if len(rawDet) > 0 {
		if details, detErr := ParsePERCCLIPDDetailJSON(rawDet); detErr == nil && len(details) > 0 {
			for ci := range ctrls {
				for pi := range ctrls[ci].PhysicalDrives {
					pd := &ctrls[ci].PhysicalDrives[pi]
					parts := strings.SplitN(pd.Location, ":", 2)
					if len(parts) != 2 {
						continue
					}
					lookupKey := fmt.Sprintf("%d:%s:%s", ctrls[ci].Slot, strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
					det, ok := details[lookupKey]
					if !ok {
						continue
					}
					if det.SerialNumber != "" {
						pd.SerialNumber = det.SerialNumber
					}
					if det.Firmware != "" {
						pd.Firmware = det.Firmware
					}
					if pd.Model == "" && det.Model != "" {
						pd.Model = det.Model
					}
					if det.TemperatureC != nil {
						pd.TemperatureC = det.TemperatureC
					}
					if det.MediaErrorCount != nil {
						pd.MediaErrorCount = det.MediaErrorCount
					}
					if det.PredictiveFail != nil {
						pd.PredictiveFailCnt = det.PredictiveFail
					}
					if det.WearRemainingPct != nil {
						pd.WearRemainingPct = det.WearRemainingPct
					}
					pd.SmartAlert = det.SmartAlert
					pd.Health = classifyPERCCLIPDHealth(pd.Status, pd.SmartAlert, pd.PredictiveFailCnt, pd.MediaErrorCount, pd.TemperatureC)
				}
				ctrls[ci].Health = recomputePERCCLIControllerHealth(&ctrls[ci])
			}
		}
	}
	return ctrls, errs
}

// ---------- smartd / smartctl ----------

type smartScanTarget struct {
	Device string
	Type   string
}

func ParseSmartScanJSON(raw []byte) ([]smartScanTarget, error) {
	var parsed struct {
		Devices []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]smartScanTarget, 0, len(parsed.Devices))
	for _, d := range parsed.Devices {
		name := strings.TrimSpace(d.Name)
		if !strings.HasPrefix(name, "/dev/") {
			continue
		}
		typ := strings.TrimSpace(d.Type)
		if typ != "" && !smartDeviceTypeRe.MatchString(typ) {
			typ = ""
		}
		out = append(out, smartScanTarget{Device: name, Type: typ})
	}
	return out, nil
}

func ParseSmartScanText(raw string) []smartScanTarget {
	var out []smartScanTarget
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(trimmed, "#"); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		m := smartScanTextLineRe.FindStringSubmatch(trimmed)
		if len(m) >= 2 && strings.HasPrefix(m[1], "/dev/") {
			typ := ""
			if len(m) >= 3 && smartDeviceTypeRe.MatchString(m[2]) {
				typ = m[2]
			}
			out = append(out, smartScanTarget{Device: m[1], Type: typ})
		}
	}
	return out
}

func ParseSmartdConf(raw string) []smartScanTarget {
	var out []smartScanTarget
	var buf strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			buf.WriteString(strings.TrimSuffix(trimmed, "\\"))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(trimmed)
		fullLine := strings.TrimSpace(buf.String())
		buf.Reset()

		fields := strings.Fields(fullLine)
		if len(fields) == 0 {
			continue
		}
		dev := fields[0]
		if dev == "DEVICESCAN" || dev == "DEFAULT" || !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		typ := ""
		for i := 1; i < len(fields)-1; i++ {
			if fields[i] == "-d" {
				cand := strings.TrimSpace(fields[i+1])
				if smartDeviceTypeRe.MatchString(cand) {
					typ = cand
				}
				break
			}
		}
		out = append(out, smartScanTarget{Device: dev, Type: typ})
	}
	return out
}

func mergeSmartTargets(lists ...[]smartScanTarget) []smartScanTarget {
	seen := make(map[string]bool)
	out := make([]smartScanTarget, 0)
	for _, list := range lists {
		for _, item := range list {
			key := item.Device + "|" + item.Type
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Device != out[j].Device {
			return out[i].Device < out[j].Device
		}
		return out[i].Type < out[j].Type
	})
	if len(out) > hwStorageMaxSmartDisks {
		out = out[:hwStorageMaxSmartDisks]
	}
	return out
}

var keyATASmartAttrIDs = map[int]bool{
	5: true, 9: true, 187: true, 188: true, 190: true,
	194: true, 196: true, 197: true, 198: true, 199: true,
	231: true, 232: true, 233: true,
}

func ParseSmartctlDiskJSON(raw []byte, target smartScanTarget, exitCode int) (SMARTDiskInfo, error) {
	var doc struct {
		Smartctl struct {
			ExitStatus int `json:"exit_status"`
		} `json:"smartctl"`
		Device struct {
			Name     string `json:"name"`
			Type     string `json:"type"`
			Protocol string `json:"protocol"`
		} `json:"device"`
		ModelName       string `json:"model_name"`
		SCSIModelName   string `json:"scsi_model_name"`
		SerialNumber    string `json:"serial_number"`
		FirmwareVersion string `json:"firmware_version"`
		UserCapacity    struct {
			Bytes uint64 `json:"bytes"`
		} `json:"user_capacity"`
		RotationRate *int `json:"rotation_rate"`
		SmartStatus  struct {
			Passed *bool `json:"passed"`
		} `json:"smart_status"`
		Temperature struct {
			Current *int `json:"current"`
		} `json:"temperature"`
		PowerOnTime struct {
			Hours *int64 `json:"power_on_time_hours"`
		} `json:"-"`
		PowerOnTimeObj struct {
			Hours *int64 `json:"hours"`
		} `json:"power_on_time"`
		NVMeLog *struct {
			CriticalWarning  int    `json:"critical_warning"`
			Temperature      *int   `json:"temperature"`
			AvailableSpare   *int   `json:"available_spare"`
			PercentageUsed   *int   `json:"percentage_used"`
			DataUnitsRead    *int64 `json:"data_units_read"`
			DataUnitsWritten *int64 `json:"data_units_written"`
			PowerCycles      *int64 `json:"power_cycles"`
			UnsafeShutdowns  *int64 `json:"unsafe_shutdowns"`
			MediaErrors      *int64 `json:"media_errors"`
			PowerOnHours     *int64 `json:"power_on_hours"`
		} `json:"nvme_smart_health_information_log"`
		ATASmartAttributes struct {
			Table []struct {
				ID         int    `json:"id"`
				Name       string `json:"name"`
				Value      int    `json:"value"`
				Worst      int    `json:"worst"`
				Thresh     int    `json:"thresh"`
				WhenFailed string `json:"when_failed"`
				Raw        struct {
					Value  int64  `json:"value"`
					String string `json:"string"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		SCSIGrownDefectList *int64 `json:"scsi_grown_defect_list"`
		SCSIErrorCounterLog *struct {
			Read *struct {
				TotalErrorsCorrected   *int64 `json:"total_errors_corrected"`
				TotalUncorrectedErrors *int64 `json:"total_uncorrected_errors"`
			} `json:"read"`
			Write *struct {
				TotalErrorsCorrected   *int64 `json:"total_errors_corrected"`
				TotalUncorrectedErrors *int64 `json:"total_uncorrected_errors"`
			} `json:"write"`
			Verify *struct {
				TotalErrorsCorrected   *int64 `json:"total_errors_corrected"`
				TotalUncorrectedErrors *int64 `json:"total_uncorrected_errors"`
			} `json:"verify"`
		} `json:"scsi_error_counter_log"`
		SCSIStartStopCycleCounter *struct {
			AccumulatedStartStopCycles      *int64 `json:"accumulated_start_stop_cycles"`
			SpecifiedCycleCountOverLifetime *int64 `json:"specified_cycle_count_over_device_lifetime"`
		} `json:"scsi_start_stop_cycle_counter"`
		SCSIPercentageUsed *int `json:"scsi_percentage_used_endurance_indicator"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return SMARTDiskInfo{}, err
	}

	bits := exitCode
	if bits <= 0 && doc.Smartctl.ExitStatus > 0 {
		bits = doc.Smartctl.ExitStatus
	}
	if bits < 0 {
		bits = 0
	}

	model := strings.TrimSpace(doc.ModelName)
	if model == "" {
		model = strings.TrimSpace(doc.SCSIModelName)
	}
	protocol := strings.TrimSpace(doc.Device.Protocol)
	mediaType := ""
	if strings.EqualFold(protocol, "NVMe") || doc.NVMeLog != nil {
		mediaType = "NVMe"
		if protocol == "" {
			protocol = "NVMe"
		}
	} else if doc.RotationRate != nil {
		if *doc.RotationRate == 0 {
			mediaType = "SSD"
		} else {
			mediaType = "HDD"
		}
	}

	info := SMARTDiskInfo{
		Device:         target.Device,
		DeviceType:     target.Type,
		Model:          model,
		SerialNumber:   strings.TrimSpace(doc.SerialNumber),
		Firmware:       strings.TrimSpace(doc.FirmwareVersion),
		Protocol:       protocol,
		MediaType:      mediaType,
		CapacityBytes:  doc.UserCapacity.Bytes,
		SmartPassed:    doc.SmartStatus.Passed,
		TemperatureC:   doc.Temperature.Current,
		PowerOnHours:   doc.PowerOnTimeObj.Hours,
		ExitStatusBits: bits,
	}
	if info.Device == "" {
		info.Device = strings.TrimSpace(doc.Device.Name)
	}
	if info.DeviceType == "" {
		info.DeviceType = strings.TrimSpace(doc.Device.Type)
	}

	var reasons []string
	if doc.NVMeLog != nil {
		if info.TemperatureC == nil && doc.NVMeLog.Temperature != nil {
			info.TemperatureC = doc.NVMeLog.Temperature
		}
		if info.PowerOnHours == nil && doc.NVMeLog.PowerOnHours != nil {
			info.PowerOnHours = doc.NVMeLog.PowerOnHours
		}
		info.WearPercentUsed = doc.NVMeLog.PercentageUsed
		info.AvailableSparePct = doc.NVMeLog.AvailableSpare
		info.MediaErrors = doc.NVMeLog.MediaErrors
		if doc.NVMeLog.CriticalWarning != 0 {
			reasons = append(reasons, fmt.Sprintf("NVMe critical_warning=0x%x", doc.NVMeLog.CriticalWarning))
		}
		if doc.NVMeLog.MediaErrors != nil && *doc.NVMeLog.MediaErrors > 0 {
			reasons = append(reasons, fmt.Sprintf("media_errors=%d", *doc.NVMeLog.MediaErrors))
		}
		appendNVMeAttr := func(id int, name, raw string) {
			info.Attributes = append(info.Attributes, SMARTAttribute{
				ID:   id,
				Name: name,
				Raw:  raw,
			})
		}
		appendNVMeAttr(1, "Critical Warning", fmt.Sprintf("0x%x", doc.NVMeLog.CriticalWarning))
		if doc.NVMeLog.AvailableSpare != nil {
			appendNVMeAttr(2, "Available Spare", fmt.Sprintf("%d%%", *doc.NVMeLog.AvailableSpare))
		}
		if doc.NVMeLog.PercentageUsed != nil {
			appendNVMeAttr(3, "Percentage Used", fmt.Sprintf("%d%%", *doc.NVMeLog.PercentageUsed))
		}
		if doc.NVMeLog.MediaErrors != nil {
			appendNVMeAttr(4, "Media Errors", strconv.FormatInt(*doc.NVMeLog.MediaErrors, 10))
		}
		if doc.NVMeLog.PowerCycles != nil {
			appendNVMeAttr(5, "Power Cycles", strconv.FormatInt(*doc.NVMeLog.PowerCycles, 10))
		}
		if doc.NVMeLog.UnsafeShutdowns != nil {
			appendNVMeAttr(6, "Unsafe Shutdowns", strconv.FormatInt(*doc.NVMeLog.UnsafeShutdowns, 10))
		}
		if doc.NVMeLog.DataUnitsRead != nil {
			appendNVMeAttr(7, "Data Units Read", strconv.FormatInt(*doc.NVMeLog.DataUnitsRead, 10))
		}
		if doc.NVMeLog.DataUnitsWritten != nil {
			appendNVMeAttr(8, "Data Units Written", strconv.FormatInt(*doc.NVMeLog.DataUnitsWritten, 10))
		}
	}

	if doc.SCSIGrownDefectList != nil {
		v := *doc.SCSIGrownDefectList
		info.ReallocatedSectors = &v
		info.Attributes = append(info.Attributes, SMARTAttribute{
			ID:   5,
			Name: "Grown Defect List",
			Raw:  strconv.FormatInt(v, 10),
		})
	}
	var scsiUncorrected int64
	if doc.SCSIErrorCounterLog != nil {
		appendSCSI := func(id int, name string, val *int64) {
			if val == nil {
				return
			}
			info.Attributes = append(info.Attributes, SMARTAttribute{
				ID:   id,
				Name: name,
				Raw:  strconv.FormatInt(*val, 10),
			})
		}
		if r := doc.SCSIErrorCounterLog.Read; r != nil {
			appendSCSI(101, "Read Corrected Errors", r.TotalErrorsCorrected)
			appendSCSI(102, "Read Uncorrected Errors", r.TotalUncorrectedErrors)
			if r.TotalUncorrectedErrors != nil {
				scsiUncorrected += *r.TotalUncorrectedErrors
			}
		}
		if w := doc.SCSIErrorCounterLog.Write; w != nil {
			appendSCSI(103, "Write Corrected Errors", w.TotalErrorsCorrected)
			appendSCSI(104, "Write Uncorrected Errors", w.TotalUncorrectedErrors)
			if w.TotalUncorrectedErrors != nil {
				scsiUncorrected += *w.TotalUncorrectedErrors
			}
		}
		if vf := doc.SCSIErrorCounterLog.Verify; vf != nil {
			appendSCSI(105, "Verify Corrected Errors", vf.TotalErrorsCorrected)
			appendSCSI(106, "Verify Uncorrected Errors", vf.TotalUncorrectedErrors)
			if vf.TotalUncorrectedErrors != nil {
				scsiUncorrected += *vf.TotalUncorrectedErrors
			}
		}
	}
	if doc.SCSIStartStopCycleCounter != nil && doc.SCSIStartStopCycleCounter.AccumulatedStartStopCycles != nil {
		rawStr := strconv.FormatInt(*doc.SCSIStartStopCycleCounter.AccumulatedStartStopCycles, 10)
		if doc.SCSIStartStopCycleCounter.SpecifiedCycleCountOverLifetime != nil {
			rawStr = fmt.Sprintf("%s / %d", rawStr, *doc.SCSIStartStopCycleCounter.SpecifiedCycleCountOverLifetime)
		}
		info.Attributes = append(info.Attributes, SMARTAttribute{
			ID:   107,
			Name: "Start-Stop Cycles",
			Raw:  rawStr,
		})
	}
	if doc.SCSIPercentageUsed != nil {
		v := *doc.SCSIPercentageUsed
		if info.WearPercentUsed == nil {
			info.WearPercentUsed = &v
		}
		info.Attributes = append(info.Attributes, SMARTAttribute{
			ID:   108,
			Name: "Endurance Used",
			Raw:  fmt.Sprintf("%d%%", v),
		})
	}

	for _, attr := range doc.ATASmartAttributes.Table {
		rawVal := attr.Raw.Value
		if attr.ID == 5 {
			v := rawVal
			info.ReallocatedSectors = &v
		} else if attr.ID == 197 {
			v := rawVal
			info.PendingSectors = &v
		} else if attr.ID == 198 {
			v := rawVal
			info.UncorrectableSectors = &v
		} else if attr.ID == 9 && info.PowerOnHours == nil {
			v := rawVal
			info.PowerOnHours = &v
		} else if (attr.ID == 194 || attr.ID == 190) && info.TemperatureC == nil {
			t := int(rawVal & 0xFF)
			if t > 0 && t < 150 {
				info.TemperatureC = &t
			}
		}
		if keyATASmartAttrIDs[attr.ID] || strings.TrimSpace(attr.WhenFailed) != "" {
			info.Attributes = append(info.Attributes, SMARTAttribute{
				ID:         attr.ID,
				Name:       attr.Name,
				Value:      attr.Value,
				Worst:      attr.Worst,
				Threshold:  attr.Thresh,
				Raw:        attr.Raw.String,
				WhenFailed: attr.WhenFailed,
			})
		}
	}

	if info.TemperatureC != nil && *info.TemperatureC <= 0 {
		info.TemperatureC = nil
	}

	health := "UNKNOWN"
	if info.SmartPassed != nil {
		if *info.SmartPassed {
			health = "OK"
		} else {
			health = "CRITICAL"
			reasons = append(reasons, "SMART overall-health FAILED")
		}
	}
	if (bits & (1 << 3)) != 0 {
		health = maxHealth(health, "CRITICAL")
		reasons = append(reasons, "smartctl DISK FAILING bit set")
	}
	if doc.NVMeLog != nil && (doc.NVMeLog.CriticalWarning != 0 || (doc.NVMeLog.MediaErrors != nil && *doc.NVMeLog.MediaErrors > 0)) {
		health = maxHealth(health, "CRITICAL")
	}

	if info.ReallocatedSectors != nil && *info.ReallocatedSectors > 0 {
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("reallocated=%d", *info.ReallocatedSectors))
	}
	if info.PendingSectors != nil && *info.PendingSectors > 0 {
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("pending=%d", *info.PendingSectors))
	}
	if info.UncorrectableSectors != nil && *info.UncorrectableSectors > 0 {
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("uncorrectable=%d", *info.UncorrectableSectors))
	}
	if info.WearPercentUsed != nil && *info.WearPercentUsed >= 90 {
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("wear_used=%d%%", *info.WearPercentUsed))
	}
	if info.TemperatureC != nil && *info.TemperatureC >= 60 {
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("temp=%dC", *info.TemperatureC))
	}
	if scsiUncorrected > 0 {
		if info.MediaErrors == nil {
			v := scsiUncorrected
			info.MediaErrors = &v
		} else {
			v := *info.MediaErrors + scsiUncorrected
			info.MediaErrors = &v
		}
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("scsi_uncorrected=%d", scsiUncorrected))
	}
	if (bits & ((1 << 4) | (1 << 5))) != 0 {
		health = maxHealth(health, "WARN")
		reasons = append(reasons, fmt.Sprintf("smartctl threshold bits=0x%x", bits))
	}

	info.Health = health
	info.HealthReason = strings.Join(reasons, "; ")
	return info, nil
}

func (c *HardwareStorageCollector) isSmartdActive(ctx context.Context) bool {
	if strings.TrimSpace(c.systemctlBin) != "" {
		sCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, _, err := c.cmdRunner(sCtx, c.systemctlBin, "is-active", "smartd")
		cancel()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			return true
		}
	}
	for _, pidFile := range []string{"/run/smartd.pid", "/var/run/smartd.pid"} {
		if _, err := c.statFn(pidFile); err == nil {
			return true
		}
	}
	return false
}

func (c *HardwareStorageCollector) runSmartctlTarget(ctx context.Context, tgt smartScanTarget) (SMARTDiskInfo, []byte, int, error) {
	args := []string{"-H", "-A", "-i", "--json=c"}
	if tgt.Type != "" {
		args = append(args, "-d", tgt.Type)
	}
	args = append(args, tgt.Device)

	dCtx, dCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
	rawDisk, exitCode, runErr := c.cmdRunner(dCtx, c.smartctlBin, args...)
	dCancel()

	if len(strings.TrimSpace(string(rawDisk))) == 0 {
		if runErr == nil {
			runErr = errors.New("empty smartctl output")
		}
		return SMARTDiskInfo{}, rawDisk, exitCode, runErr
	}
	diskInfo, pErr := ParseSmartctlDiskJSON(rawDisk, tgt, exitCode)
	if pErr != nil {
		return SMARTDiskInfo{}, rawDisk, exitCode, pErr
	}
	return diskInfo, rawDisk, exitCode, nil
}

func (c *HardwareStorageCollector) existingBlockDeviceCandidates(candidates ...string) []string {
	seen := make(map[string]bool, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" || !strings.HasPrefix(cand, "/dev/") || seen[cand] {
			continue
		}
		seen[cand] = true
		if c.statFn != nil {
			if _, err := c.statFn(cand); err != nil {
				continue
			}
		}
		out = append(out, cand)
	}
	return out
}

func isRAIDVirtualSmartDisk(d SMARTDiskInfo, raidCtrls []RAIDController) bool {
	if d.SmartPassed != nil || d.PowerOnHours != nil || len(d.Attributes) > 0 || d.WearPercentUsed != nil {
		return false
	}
	dt := strings.ToLower(strings.TrimSpace(d.DeviceType))
	if dt != "" && dt != "scsi" {
		return false
	}
	lowModel := strings.ToLower(strings.TrimSpace(d.Model))
	for _, marker := range []string{
		"perc ", "megaraid", "logical volume", "smart array",
		"mr9", "avago", "lsi ", "dell perc", "hp logical", "hpe logical",
	} {
		if strings.Contains(lowModel, marker) {
			return true
		}
	}
	for _, ctrl := range raidCtrls {
		if len(ctrl.PhysicalDrives) == 0 {
			continue
		}
		for _, ld := range ctrl.LogicalDrives {
			if ld.DiskName != "" && strings.TrimSpace(ld.DiskName) == strings.TrimSpace(d.Device) {
				return true
			}
		}
	}
	return false
}

func smartDiskDetailScore(d SMARTDiskInfo) int {
	score := 0
	if d.SmartPassed != nil {
		score += 4
	}
	if len(d.Attributes) > 0 {
		score += 2
	}
	if d.TemperatureC != nil {
		score++
	}
	if d.PowerOnHours != nil {
		score++
	}
	return score
}

func dedupeSMARTDisks(disks []SMARTDiskInfo) []SMARTDiskInfo {
	if len(disks) <= 1 {
		return disks
	}
	idxBySerial := make(map[string]int, len(disks))
	out := make([]SMARTDiskInfo, 0, len(disks))
	for _, d := range disks {
		sn := strings.ToUpper(strings.TrimSpace(d.SerialNumber))
		if sn == "" {
			out = append(out, d)
			continue
		}
		if existingIdx, ok := idxBySerial[sn]; ok {
			if smartDiskDetailScore(d) > smartDiskDetailScore(out[existingIdx]) {
				out[existingIdx] = d
			}
			continue
		}
		idxBySerial[sn] = len(out)
		out = append(out, d)
	}
	return out
}

func (c *HardwareStorageCollector) autoDiscoverRAIDSmartDisks(ctx context.Context, raidCtrls []RAIDController, existingTargets []smartScanTarget) []SMARTDiskInfo {
	if len(raidCtrls) == 0 {
		return nil
	}
	hasCCISSTarget := false
	hasMegaRAIDTarget := false
	for _, t := range existingTargets {
		lowT := strings.ToLower(strings.TrimSpace(t.Type))
		if strings.HasPrefix(lowT, "cciss,") {
			hasCCISSTarget = true
		}
		if strings.Contains(lowT, "megaraid,") {
			hasMegaRAIDTarget = true
		}
	}

	var discovered []SMARTDiskInfo
	for _, ctrl := range raidCtrls {
		switch ctrl.Tool {
		case "ssacli":
			if hasCCISSTarget {
				continue
			}
			var rawCands []string
			for _, ld := range ctrl.LogicalDrives {
				rawCands = append(rawCands, ld.DiskName)
			}
			rawCands = append(rawCands, "/dev/sda", "/dev/sg0", "/dev/sg1")
			cands := c.existingBlockDeviceCandidates(rawCands...)
			var workingBase string
			var firstDisk SMARTDiskInfo
			for _, cand := range cands {
				di, _, _, err := c.runSmartctlTarget(ctx, smartScanTarget{Device: cand, Type: "cciss,0"})
				if err == nil && (di.SmartPassed != nil || di.Model != "" || di.SerialNumber != "") {
					workingBase = cand
					firstDisk = di
					break
				}
			}
			if workingBase == "" {
				continue
			}
			discovered = append(discovered, firstDisk)
			hasCCISSTarget = true

			count := len(ctrl.PhysicalDrives)
			if count > 32 {
				count = 32
			}
			if count > 1 {
				for idx := 1; idx < count; idx++ {
					di, _, _, err := c.runSmartctlTarget(ctx, smartScanTarget{
						Device: workingBase,
						Type:   fmt.Sprintf("cciss,%d", idx),
					})
					if err == nil && (di.SmartPassed != nil || di.Model != "" || di.SerialNumber != "") {
						discovered = append(discovered, di)
					}
				}
			} else if count == 0 {
				consecutiveMisses := 0
				for idx := 1; idx < 16; idx++ {
					di, _, _, err := c.runSmartctlTarget(ctx, smartScanTarget{
						Device: workingBase,
						Type:   fmt.Sprintf("cciss,%d", idx),
					})
					if err == nil && (di.SmartPassed != nil || di.Model != "" || di.SerialNumber != "") {
						discovered = append(discovered, di)
						consecutiveMisses = 0
					} else {
						consecutiveMisses++
						if consecutiveMisses >= 2 {
							break
						}
					}
				}
			}

		case "perccli":
			if hasMegaRAIDTarget {
				continue
			}
			var pdList []RAIDPhysicalDrive
			for _, pd := range ctrl.PhysicalDrives {
				if strings.TrimSpace(pd.perccliDID) != "" {
					pdList = append(pdList, pd)
				}
			}
			if len(pdList) == 0 {
				continue
			}
			var rawCands []string
			rawCands = append(rawCands, "/dev/bus/0", "/dev/sda")
			for _, ld := range ctrl.LogicalDrives {
				rawCands = append(rawCands, ld.DiskName)
			}
			cands := c.existingBlockDeviceCandidates(rawCands...)
			if len(cands) == 0 {
				continue
			}
			workingBase := ""
			for _, pd := range pdList {
				did := strings.TrimSpace(pd.perccliDID)
				typesToTry := []string{"megaraid," + did, "sat+megaraid," + did}
				if strings.EqualFold(pd.Interface, "SATA") {
					typesToTry = []string{"sat+megaraid," + did, "megaraid," + did}
				}
				baseList := cands
				if workingBase != "" {
					baseList = []string{workingBase}
				}
				found := false
				for _, cand := range baseList {
					for _, tp := range typesToTry {
						di, _, _, err := c.runSmartctlTarget(ctx, smartScanTarget{Device: cand, Type: tp})
						if err == nil && (di.SmartPassed != nil || di.Model != "" || di.SerialNumber != "") {
							discovered = append(discovered, di)
							workingBase = cand
							hasMegaRAIDTarget = true
							found = true
							break
						}
					}
					if found {
						break
					}
				}
			}
		}
	}
	return discovered
}

func (c *HardwareStorageCollector) collectSMART(ctx context.Context, raidCtrls []RAIDController) SMARTSection {
	sec := SMARTSection{
		Available:    true,
		SmartdBinary: strings.TrimSpace(c.smartdBin) != "",
		SmartdActive: c.isSmartdActive(ctx),
		SmartctlPath: c.smartctlBin,
		Disks:        []SMARTDiskInfo{},
	}

	if strings.TrimSpace(c.smartctlBin) == "" {
		sec.Errors = append(sec.Errors, "smartd is installed, but smartctl binary was not found")
		return sec
	}

	var scanTargets []smartScanTarget
	sCtx, sCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
	rawScan, _, scanErr := c.cmdRunner(sCtx, c.smartctlBin, "--scan-open", "--json=c")
	sCancel()
	if parsed, err := ParseSmartScanJSON(rawScan); err == nil {
		scanTargets = parsed
	} else {
		tCtx, tCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
		rawText, _, textErr := c.cmdRunner(tCtx, c.smartctlBin, "--scan-open")
		tCancel()
		if textErr == nil || len(rawText) > 0 {
			scanTargets = ParseSmartScanText(string(rawText))
		} else if scanErr != nil {
			sec.Errors = append(sec.Errors, fmt.Sprintf("smartctl --scan-open failed: %v", scanErr))
		}
	}

	var confTargets []smartScanTarget
	if c.smartdConfPath != "" {
		if rawConf, err := c.readFileFn(c.smartdConfPath); err == nil {
			confTargets = ParseSmartdConf(string(rawConf))
		}
	}

	targets := mergeSmartTargets(scanTargets, confTargets)
	for _, tgt := range targets {
		args := []string{"-H", "-A", "-i", "--json=c"}
		if tgt.Type != "" {
			args = append(args, "-d", tgt.Type)
		}
		args = append(args, tgt.Device)

		dCtx, dCancel := context.WithTimeout(ctx, hwStorageCmdTimeout)
		rawDisk, exitCode, runErr := c.cmdRunner(dCtx, c.smartctlBin, args...)
		dCancel()

		if len(strings.TrimSpace(string(rawDisk))) == 0 {
			if runErr != nil {
				sec.Errors = append(sec.Errors, fmt.Sprintf("smartctl %s failed: %v", tgt.Device, runErr))
			}
			continue
		}
		diskInfo, pErr := ParseSmartctlDiskJSON(rawDisk, tgt, exitCode)
		if pErr != nil {
			if (exitCode & 0x07) != 0 {
				sec.Errors = append(sec.Errors, fmt.Sprintf("smartctl %s failed (exit=%d): %v", tgt.Device, exitCode, runErr))
			} else {
				sec.Errors = append(sec.Errors, fmt.Sprintf("smartctl %s JSON parse failed: %v", tgt.Device, pErr))
			}
			continue
		}
		sec.Disks = append(sec.Disks, diskInfo)
	}

	if extra := c.autoDiscoverRAIDSmartDisks(ctx, raidCtrls, targets); len(extra) > 0 {
		sec.Disks = append(sec.Disks, extra...)
	}

	filtered := make([]SMARTDiskInfo, 0, len(sec.Disks))
	for _, d := range sec.Disks {
		if isRAIDVirtualSmartDisk(d, raidCtrls) {
			continue
		}
		filtered = append(filtered, d)
	}
	sec.Disks = dedupeSMARTDisks(filtered)
	return sec
}
