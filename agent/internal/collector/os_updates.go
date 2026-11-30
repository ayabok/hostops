package collector

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxOsUpdateOutputTailBytes = 32768
	maxOsUpdateJobsRetained    = 10
	maxOsUpdatePkgNameLen      = 128
)

var (
	ErrOsUpdateBusy          = errors.New("os update operation is already in progress")
	ErrOsUpdateInvalidMode   = errors.New("invalid os update mode (must be 'security' or 'all')")
	ErrOsUpdateInvalidPkg    = errors.New("invalid package name")
	ErrOsUpdateUnsupportedPM = errors.New("no supported package manager found")

	pkgNamePattern = regexp.MustCompile(`^[a-zA-Z0-9.+:~_-]+$`)
)

type OsUpdatePackage struct {
	Name             string `json:"name"`
	CurrentVersion   string `json:"current_version"`
	CandidateVersion string `json:"candidate_version"`
	Arch             string `json:"arch"`
	Repository       string `json:"repository"`
	IsSecurity       bool   `json:"is_security"`
}

type OsUpdateCheckResult struct {
	Supported      bool              `json:"supported"`
	PackageManager string            `json:"package_manager"`
	TotalCount     int               `json:"total_count"`
	SecurityCount  int               `json:"security_count"`
	RebootRequired bool              `json:"reboot_required"`
	RebootPackages []string          `json:"reboot_packages"`
	Packages       []OsUpdatePackage `json:"packages"`
	CheckedAt      string            `json:"checked_at"`
	Error          string            `json:"error,omitempty"`
}

type OsUpdateApplyRequest struct {
	Mode            string   `json:"mode"`
	ExcludePackages []string `json:"exclude_packages"`
}

type OsUpdateJob struct {
	JobID                  string   `json:"job_id"`
	Status                 string   `json:"status"`
	Mode                   string   `json:"mode"`
	PackageManager         string   `json:"package_manager"`
	UpgradedCount          int      `json:"upgraded_count"`
	UpgradedPackages       []string `json:"upgraded_packages"`
	RebootRequired         bool     `json:"reboot_required"`
	RebootPackages         []string `json:"reboot_packages"`
	RemainingCount         int      `json:"remaining_count"`
	RemainingSecurityCount int      `json:"remaining_security_count"`
	OutputTail             string   `json:"output_tail"`
	Error                  string   `json:"error,omitempty"`
	StartedAt              string   `json:"started_at"`
	FinishedAt             string   `json:"finished_at,omitempty"`
}

type OsRebootRequest struct {
	DelaySec int    `json:"delay_sec"`
	Reason   string `json:"reason"`
}

type cmdRunnerFn func(ctx context.Context, env []string, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)

type OsUpdateManager struct {
	opMu       sync.Mutex
	stateMu    sync.RWMutex
	lastCheck  *OsUpdateCheckResult
	jobs       map[string]*OsUpdateJob
	jobOrder   []string
	lookPathFn func(file string) (string, error)
	runCmdFn   cmdRunnerFn
	readFileFn func(name string) ([]byte, error)
	statFn     func(name string) (os.FileInfo, error)
	nowFn      func() time.Time
}

type OsUpdateDeps struct {
	LookPath func(file string) (string, error)
	RunCmd   cmdRunnerFn
	ReadFile func(name string) ([]byte, error)
	Stat     func(name string) (os.FileInfo, error)
	Now      func() time.Time
}

func NewOsUpdateManager() *OsUpdateManager {
	return NewOsUpdateManagerWithDeps(OsUpdateDeps{})
}

func NewOsUpdateManagerWithDeps(deps OsUpdateDeps) *OsUpdateManager {
	m := &OsUpdateManager{
		jobs:       make(map[string]*OsUpdateJob),
		lookPathFn: exec.LookPath,
		runCmdFn:   defaultRunCmd,
		readFileFn: os.ReadFile,
		statFn:     os.Stat,
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
	if deps.LookPath != nil {
		m.lookPathFn = deps.LookPath
	}
	if deps.RunCmd != nil {
		m.runCmdFn = deps.RunCmd
	}
	if deps.ReadFile != nil {
		m.readFileFn = deps.ReadFile
	}
	if deps.Stat != nil {
		m.statFn = deps.Stat
	}
	if deps.Now != nil {
		m.nowFn = deps.Now
	}
	return m
}

func defaultRunCmd(ctx context.Context, env []string, name string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, err
}

func ValidatePackageName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > maxOsUpdatePkgNameLen || strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("%w: %q", ErrOsUpdateInvalidPkg, name)
	}
	if !pkgNamePattern.MatchString(trimmed) {
		return fmt.Errorf("%w: %q", ErrOsUpdateInvalidPkg, name)
	}
	return nil
}

func (m *OsUpdateManager) detectPackageManager() string {
	for _, item := range []struct {
		bin string
		pm  string
	}{
		{"apt-get", "apt"},
		{"dnf", "dnf"},
		{"yum", "yum"},
		{"apk", "apk"},
	} {
		if _, err := m.lookPathFn(item.bin); err == nil {
			return item.pm
		}
	}
	return ""
}

func (m *OsUpdateManager) LastCheck() *OsUpdateCheckResult {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if m.lastCheck == nil {
		return nil
	}
	cp := *m.lastCheck
	cp.RebootPackages = append([]string(nil), m.lastCheck.RebootPackages...)
	cp.Packages = append([]OsUpdatePackage(nil), m.lastCheck.Packages...)
	return &cp
}

func (m *OsUpdateManager) storeLastCheck(res *OsUpdateCheckResult) {
	if res == nil {
		return
	}
	cp := *res
	cp.RebootPackages = append([]string(nil), res.RebootPackages...)
	cp.Packages = append([]OsUpdatePackage(nil), res.Packages...)
	m.stateMu.Lock()
	m.lastCheck = &cp
	m.stateMu.Unlock()
}

func (m *OsUpdateManager) Check(ctx context.Context, refresh bool) (*OsUpdateCheckResult, error) {
	if !m.opMu.TryLock() {
		return nil, ErrOsUpdateBusy
	}
	defer m.opMu.Unlock()
	return m.checkLocked(ctx, refresh)
}

func (m *OsUpdateManager) checkLocked(ctx context.Context, refresh bool) (*OsUpdateCheckResult, error) {
	pm := m.detectPackageManager()
	checkedAt := m.nowFn().UTC().Format(time.RFC3339)
	if pm == "" {
		res := &OsUpdateCheckResult{
			Supported:      false,
			PackageManager: "",
			RebootPackages: []string{},
			Packages:       []OsUpdatePackage{},
			CheckedAt:      checkedAt,
		}
		m.storeLastCheck(res)
		return res, nil
	}

	var (
		pkgs []OsUpdatePackage
		err  error
	)
	switch pm {
	case "apt":
		pkgs, err = m.checkApt(ctx, refresh)
	case "dnf", "yum":
		pkgs, err = m.checkDnfOrYum(ctx, pm, refresh)
	case "apk":
		pkgs, err = m.checkApk(ctx, refresh)
	}

	rebootReq, rebootPkgs := m.detectRebootRequired(ctx)
	if pkgs == nil {
		pkgs = []OsUpdatePackage{}
	}
	secCount := 0
	for _, p := range pkgs {
		if p.IsSecurity {
			secCount++
		}
	}

	res := &OsUpdateCheckResult{
		Supported:      true,
		PackageManager: pm,
		TotalCount:     len(pkgs),
		SecurityCount:  secCount,
		RebootRequired: rebootReq,
		RebootPackages: rebootPkgs,
		Packages:       pkgs,
		CheckedAt:      checkedAt,
	}
	if err != nil {
		res.Error = err.Error()
		m.storeLastCheck(res)
		return res, err
	}
	m.storeLastCheck(res)
	return res, nil
}

func (m *OsUpdateManager) checkApt(ctx context.Context, refresh bool) ([]OsUpdatePackage, error) {
	env := []string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}
	if refresh {
		stdout, stderr, code, err := m.runCmdFn(ctx, env, "apt-get", "update", "-qq")
		if err != nil || code != 0 {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = strings.TrimSpace(string(stdout))
			}
			if msg == "" && err != nil {
				msg = err.Error()
			}
			return nil, fmt.Errorf("apt-get update failed (code %d): %s", code, truncateTail(msg, 400))
		}
	}
	stdout, stderr, code, err := m.runCmdFn(
		ctx,
		env,
		"apt-get",
		"-s",
		"-o",
		"Debug::NoLocking=true",
		"upgrade",
	)
	if err != nil || code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return nil, fmt.Errorf("apt-get -s upgrade failed (code %d): %s", code, truncateTail(msg, 400))
	}
	return ParseAptSimulatedUpgrade(string(stdout)), nil
}

func ParseAptSimulatedUpgrade(output string) []OsUpdatePackage {
	var pkgs []OsUpdatePackage
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "Inst "))
		openParen := strings.IndexByte(rest, '(')
		closeParen := strings.LastIndexByte(rest, ')')
		if openParen <= 0 || closeParen <= openParen {
			continue
		}
		left := strings.TrimSpace(rest[:openParen])
		inner := strings.TrimSpace(rest[openParen+1 : closeParen])

		pkgName := left
		curVer := ""
		if openBrk := strings.IndexByte(left, '['); openBrk > 0 {
			pkgName = strings.TrimSpace(left[:openBrk])
			if closeBrk := strings.IndexByte(left[openBrk:], ']'); closeBrk > 0 {
				curVer = strings.TrimSpace(left[openBrk+1 : openBrk+closeBrk])
			}
		}
		if pkgName == "" {
			continue
		}
		if _, ok := seen[pkgName]; ok {
			continue
		}

		// Parse "(<candidate> <origin...> [<arch>])"
		arch := ""
		innerWithoutArch := inner
		if idx := strings.LastIndexByte(inner, '['); idx >= 0 && strings.HasSuffix(inner, "]") {
			arch = strings.TrimSpace(inner[idx+1 : len(inner)-1])
			innerWithoutArch = strings.TrimSpace(inner[:idx])
		}
		parts := strings.Fields(innerWithoutArch)
		if len(parts) == 0 {
			continue
		}
		candVer := parts[0]
		origin := ""
		if len(parts) > 1 {
			origin = strings.Join(parts[1:], " ")
		}

		seen[pkgName] = struct{}{}
		pkgs = append(pkgs, OsUpdatePackage{
			Name:             pkgName,
			CurrentVersion:   curVer,
			CandidateVersion: candVer,
			Arch:             arch,
			Repository:       origin,
			IsSecurity:       isAptSecurityOrigin(origin),
		})
	}
	sort.Slice(pkgs, func(i, j int) bool {
		return pkgs[i].Name < pkgs[j].Name
	})
	return pkgs
}

func isAptSecurityOrigin(origin string) bool {
	lower := strings.ToLower(origin)
	return strings.Contains(lower, "-security") ||
		strings.Contains(lower, "security.debian.org") ||
		strings.Contains(lower, "security.ubuntu.com") ||
		strings.Contains(lower, "debian-security") ||
		strings.Contains(lower, "/esm") ||
		strings.Contains(lower, ":esm")
}

func (m *OsUpdateManager) checkDnfOrYum(ctx context.Context, pm string, refresh bool) ([]OsUpdatePackage, error) {
	env := []string{"LC_ALL=C"}
	args := []string{"-q", "check-update"}
	if refresh {
		args = append([]string{"-q", "--refresh"}, "check-update")
	}
	stdout, stderr, code, err := m.runCmdFn(ctx, env, pm, args...)
	// dnf/yum check-update exits 100 when updates are available, 0 when up-to-date.
	if code != 0 && code != 100 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s check-update failed (code %d): %s", pm, code, truncateTail(msg, 400))
	}

	var secOutput string
	secStdout, _, secCode, secErr := m.runCmdFn(ctx, env, pm, "-q", "updateinfo", "list", "updates", "security")
	if secErr == nil || secCode == 0 {
		secOutput = string(secStdout)
	}
	return ParseDnfCheckUpdate(string(stdout), secOutput), nil
}

func ParseDnfCheckUpdate(checkOutput, securityOutput string) []OsUpdatePackage {
	var pkgs []OsUpdatePackage
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(checkOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Obsoleting Packages") || strings.HasPrefix(line, "Security:") {
			break
		}
		if strings.HasPrefix(line, "Last metadata expiration check") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		nameArch := fields[0]
		dotIdx := strings.LastIndexByte(nameArch, '.')
		if dotIdx <= 0 || dotIdx == len(nameArch)-1 {
			continue
		}
		name := nameArch[:dotIdx]
		arch := nameArch[dotIdx+1:]
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		pkgs = append(pkgs, OsUpdatePackage{
			Name:             name,
			CandidateVersion: fields[1],
			Arch:             arch,
			Repository:       fields[2],
		})
	}

	if strings.TrimSpace(securityOutput) != "" {
		secNevras := parseDnfSecurityNevras(securityOutput)
		for i := range pkgs {
			if matchDnfSecurityPackage(pkgs[i].Name, secNevras) {
				pkgs[i].IsSecurity = true
			}
		}
	}

	sort.Slice(pkgs, func(i, j int) bool {
		return pkgs[i].Name < pkgs[j].Name
	})
	return pkgs
}

func parseDnfSecurityNevras(output string) []string {
	var nevras []string
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Last metadata") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		nevras = append(nevras, fields[len(fields)-1])
	}
	return nevras
}

func matchDnfSecurityPackage(pkgName string, nevras []string) bool {
	prefix := pkgName + "-"
	for _, nevra := range nevras {
		if !strings.HasPrefix(nevra, prefix) {
			continue
		}
		rest := nevra[len(prefix):]
		if len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
	}
	return false
}

func (m *OsUpdateManager) checkApk(ctx context.Context, refresh bool) ([]OsUpdatePackage, error) {
	env := []string{"LC_ALL=C"}
	if refresh {
		stdout, stderr, code, err := m.runCmdFn(ctx, env, "apk", "update")
		if err != nil || code != 0 {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = strings.TrimSpace(string(stdout))
			}
			if msg == "" && err != nil {
				msg = err.Error()
			}
			return nil, fmt.Errorf("apk update failed (code %d): %s", code, truncateTail(msg, 400))
		}
	}
	stdout, stderr, code, err := m.runCmdFn(ctx, env, "apk", "list", "--upgradable")
	if err != nil || code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(stdout))
		}
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return nil, fmt.Errorf("apk list --upgradable failed (code %d): %s", code, truncateTail(msg, 400))
	}
	return ParseApkUpgradable(string(stdout)), nil
}

func ParseApkUpgradable(output string) []OsUpdatePackage {
	var pkgs []OsUpdatePackage
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		// Example: busybox-1.36.1-r29 x86_64 {busybox} (GPL-2.0-only) [upgradable from: busybox-1.36.1-r28]
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		nv := fields[0]
		arch := fields[1]
		name, candVer := splitApkNameVersion(nv)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		origin := ""
		if bStart := strings.IndexByte(line, '{'); bStart >= 0 {
			if bEnd := strings.IndexByte(line[bStart:], '}'); bEnd > 0 {
				origin = strings.TrimSpace(line[bStart+1 : bStart+bEnd])
			}
		}
		curVer := ""
		if marker := "[upgradable from:"; strings.Contains(line, marker) {
			idx := strings.Index(line, marker)
			sub := strings.TrimSpace(line[idx+len(marker):])
			sub = strings.TrimSuffix(sub, "]")
			sub = strings.TrimSpace(sub)
			if strings.HasPrefix(sub, name+"-") {
				curVer = strings.TrimPrefix(sub, name+"-")
			} else {
				_, curVer = splitApkNameVersion(sub)
			}
		}
		seen[name] = struct{}{}
		pkgs = append(pkgs, OsUpdatePackage{
			Name:             name,
			CurrentVersion:   curVer,
			CandidateVersion: candVer,
			Arch:             arch,
			Repository:       origin,
		})
	}
	sort.Slice(pkgs, func(i, j int) bool {
		return pkgs[i].Name < pkgs[j].Name
	})
	return pkgs
}

func splitApkNameVersion(nv string) (string, string) {
	// APK nv format: <name>-<ver>-r<rel>
	lastDash := strings.LastIndexByte(nv, '-')
	if lastDash <= 0 {
		return nv, ""
	}
	prev := nv[:lastDash]
	verDash := strings.LastIndexByte(prev, '-')
	if verDash <= 0 {
		return prev, nv[lastDash+1:]
	}
	return nv[:verDash], nv[verDash+1:]
}

func (m *OsUpdateManager) detectRebootRequired(ctx context.Context) (bool, []string) {
	rebootRequired := false
	var pkgs []string

	if _, err := m.statFn("/var/run/reboot-required"); err == nil {
		rebootRequired = true
		if raw, rerr := m.readFileFn("/var/run/reboot-required.pkgs"); rerr == nil {
			seen := make(map[string]struct{})
			for _, line := range strings.Split(string(raw), "\n") {
				t := strings.TrimSpace(line)
				if t == "" {
					continue
				}
				if _, ok := seen[t]; ok {
					continue
				}
				seen[t] = struct{}{}
				pkgs = append(pkgs, t)
			}
		}
	} else if _, err := m.lookPathFn("needs-restarting"); err == nil {
		_, _, code, _ := m.runCmdFn(ctx, []string{"LC_ALL=C"}, "needs-restarting", "-r")
		if code == 1 {
			rebootRequired = true
		}
	}

	if pkgs == nil {
		pkgs = []string{}
	}
	return rebootRequired, pkgs
}

func (m *OsUpdateManager) StartApply(req OsUpdateApplyRequest, timeout time.Duration) (*OsUpdateJob, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "security" && mode != "all" {
		return nil, ErrOsUpdateInvalidMode
	}

	excludeSet := make(map[string]struct{}, len(req.ExcludePackages))
	var excludeList []string
	for _, rawPkg := range req.ExcludePackages {
		pkg := strings.TrimSpace(rawPkg)
		if pkg == "" {
			continue
		}
		if err := ValidatePackageName(pkg); err != nil {
			return nil, err
		}
		if _, ok := excludeSet[pkg]; !ok {
			excludeSet[pkg] = struct{}{}
			excludeList = append(excludeList, pkg)
		}
	}

	pm := m.detectPackageManager()
	if pm == "" {
		return nil, ErrOsUpdateUnsupportedPM
	}

	if !m.opMu.TryLock() {
		return nil, ErrOsUpdateBusy
	}

	if timeout <= 0 {
		timeout = 900 * time.Second
	}

	jobID, err := randomHexID(12)
	if err != nil {
		m.opMu.Unlock()
		return nil, err
	}

	job := &OsUpdateJob{
		JobID:            jobID,
		Status:           "running",
		Mode:             mode,
		PackageManager:   pm,
		UpgradedPackages: []string{},
		RebootPackages:   []string{},
		StartedAt:        m.nowFn().UTC().Format(time.RFC3339),
	}

	m.stateMu.Lock()
	m.jobs[jobID] = job
	m.jobOrder = append(m.jobOrder, jobID)
	for len(m.jobOrder) > maxOsUpdateJobsRetained {
		oldest := m.jobOrder[0]
		m.jobOrder = m.jobOrder[1:]
		if oldest != jobID {
			if existing, ok := m.jobs[oldest]; ok && existing.Status != "running" {
				delete(m.jobs, oldest)
			}
		}
	}
	snapshot := cloneJob(job)
	m.stateMu.Unlock()

	go m.runApplyJob(jobID, pm, mode, excludeList, excludeSet, timeout)
	return snapshot, nil
}

func (m *OsUpdateManager) runApplyJob(
	jobID string,
	pm string,
	mode string,
	excludeList []string,
	excludeSet map[string]struct{},
	timeout time.Duration,
) {
	defer m.opMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// 1. Check current candidates
	beforeCheck, checkErr := m.checkLocked(ctx, true)
	if checkErr != nil {
		m.finishJob(jobID, "failed", nil, beforeCheck, "", checkErr.Error())
		return
	}

	var targetNames []string
	for _, pkg := range beforeCheck.Packages {
		if _, excluded := excludeSet[pkg.Name]; excluded {
			continue
		}
		if mode == "security" && !pkg.IsSecurity {
			continue
		}
		if err := ValidatePackageName(pkg.Name); err != nil {
			m.finishJob(jobID, "failed", nil, beforeCheck, "", err.Error())
			return
		}
		targetNames = append(targetNames, pkg.Name)
	}

	if len(targetNames) == 0 {
		m.finishJob(jobID, "succeeded", []string{}, beforeCheck, "No matching packages to upgrade.", "")
		return
	}

	// 2. Run upgrade
	var (
		stdout []byte
		stderr []byte
		code   int
		runErr error
	)

	switch pm {
	case "apt":
		env := []string{
			"DEBIAN_FRONTEND=noninteractive",
			"LC_ALL=C",
			"NEEDRESTART_MODE=l",
		}
		baseArgs := []string{
			"-y",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
		}
		var args []string
		if mode == "security" || len(excludeSet) > 0 {
			args = append(baseArgs, "--only-upgrade", "install")
			args = append(args, targetNames...)
		} else {
			args = append(baseArgs, "upgrade")
		}
		stdout, stderr, code, runErr = m.runCmdFn(ctx, env, "apt-get", args...)

	case "dnf", "yum":
		env := []string{"LC_ALL=C"}
		args := []string{"-y", "upgrade"}
		if mode == "security" {
			args = append(args, "--security")
		}
		if len(excludeList) > 0 {
			args = append(args, "--exclude="+strings.Join(excludeList, ","))
		}
		stdout, stderr, code, runErr = m.runCmdFn(ctx, env, pm, args...)

	case "apk":
		if mode == "security" {
			m.finishJob(jobID, "failed", nil, beforeCheck, "", "security-only upgrade is not supported on apk")
			return
		}
		stdout, stderr, code, runErr = m.runCmdFn(ctx, []string{"LC_ALL=C"}, "apk", "upgrade")
	}

	combined := combineOutputs(stdout, stderr)
	if runErr != nil || code != 0 {
		errMsg := fmt.Sprintf("%s upgrade failed (exit code %d)", pm, code)
		if runErr != nil && code < 0 {
			errMsg = runErr.Error()
		}
		afterErr, _ := m.checkLocked(ctx, false)
		m.finishJob(jobID, "failed", nil, afterErr, combined, errMsg)
		return
	}

	// 3. Re-check remaining packages & reboot status
	afterCheck, _ := m.checkLocked(ctx, false)
	upgraded := computeUpgradedPackages(targetNames, beforeCheck, afterCheck)
	m.finishJob(jobID, "succeeded", upgraded, afterCheck, combined, "")
}

func computeUpgradedPackages(targets []string, before, after *OsUpdateCheckResult) []string {
	if before == nil || after == nil {
		return append([]string(nil), targets...)
	}
	afterMap := make(map[string]string, len(after.Packages))
	for _, p := range after.Packages {
		afterMap[p.Name] = p.CandidateVersion
	}
	beforeMap := make(map[string]string, len(before.Packages))
	for _, p := range before.Packages {
		beforeMap[p.Name] = p.CandidateVersion
	}
	var upgraded []string
	for _, name := range targets {
		if _, stillPending := afterMap[name]; !stillPending {
			upgraded = append(upgraded, name)
		} else if afterMap[name] != beforeMap[name] {
			upgraded = append(upgraded, name)
		}
	}
	if upgraded == nil {
		upgraded = []string{}
	}
	return upgraded
}

func (m *OsUpdateManager) finishJob(
	jobID string,
	status string,
	upgraded []string,
	afterCheck *OsUpdateCheckResult,
	output string,
	errMsg string,
) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	job, ok := m.jobs[jobID]
	if !ok {
		return
	}
	job.Status = status
	if upgraded != nil {
		job.UpgradedPackages = append([]string(nil), upgraded...)
		job.UpgradedCount = len(upgraded)
	}
	if afterCheck != nil {
		job.RebootRequired = afterCheck.RebootRequired
		job.RebootPackages = append([]string(nil), afterCheck.RebootPackages...)
		job.RemainingCount = afterCheck.TotalCount
		job.RemainingSecurityCount = afterCheck.SecurityCount
	}
	job.OutputTail = truncateTail(output, maxOsUpdateOutputTailBytes)
	job.Error = errMsg
	job.FinishedAt = m.nowFn().UTC().Format(time.RFC3339)
}

func (m *OsUpdateManager) GetJob(jobID string) (*OsUpdateJob, bool) {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	job, ok := m.jobs[strings.TrimSpace(jobID)]
	if !ok {
		return nil, false
	}
	return cloneJob(job), true
}

func cloneJob(job *OsUpdateJob) *OsUpdateJob {
	if job == nil {
		return nil
	}
	cp := *job
	cp.UpgradedPackages = append([]string(nil), job.UpgradedPackages...)
	cp.RebootPackages = append([]string(nil), job.RebootPackages...)
	return &cp
}

func (m *OsUpdateManager) ScheduleReboot(ctx context.Context, delaySec int, reason string) (int, string, error) {
	if delaySec <= 0 {
		delaySec = 15
	}
	if delaySec < 5 {
		delaySec = 5
	}
	if delaySec > 120 {
		delaySec = 120
	}
	cleanReason := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, strings.TrimSpace(reason))
	if cleanReason == "" {
		cleanReason = "HostOps scheduled OS update reboot"
	}
	if len(cleanReason) > 120 {
		cleanReason = cleanReason[:120]
	}

	if _, err := m.lookPathFn("systemd-run"); err == nil {
		args := []string{
			fmt.Sprintf("--on-active=%ds", delaySec),
			"--description=" + cleanReason,
			"systemctl",
			"reboot",
		}
		stdout, stderr, code, rerr := m.runCmdFn(ctx, nil, "systemd-run", args...)
		if rerr != nil || code != 0 {
			msg := strings.TrimSpace(combineOutputs(stdout, stderr))
			if msg == "" && rerr != nil {
				msg = rerr.Error()
			}
			return delaySec, "", fmt.Errorf("systemd-run reboot failed: %s", msg)
		}
		return delaySec, "systemd-run", nil
	}

	if _, err := m.lookPathFn("shutdown"); err == nil {
		stdout, stderr, code, rerr := m.runCmdFn(ctx, nil, "shutdown", "-r", "+1", cleanReason)
		if rerr != nil || code != 0 {
			msg := strings.TrimSpace(combineOutputs(stdout, stderr))
			if msg == "" && rerr != nil {
				msg = rerr.Error()
			}
			return 60, "", fmt.Errorf("shutdown -r failed: %s", msg)
		}
		return 60, "shutdown", nil
	}

	return delaySec, "", errors.New("neither systemd-run nor shutdown command found")
}

func combineOutputs(stdout, stderr []byte) string {
	outStr := strings.TrimSpace(string(stdout))
	errStr := strings.TrimSpace(string(stderr))
	if outStr == "" {
		return errStr
	}
	if errStr == "" {
		return outStr
	}
	return outStr + "\n" + errStr
}

func truncateTail(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return s[len(s)-maxBytes:]
}

func randomHexID(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
