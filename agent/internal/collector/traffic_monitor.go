package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hostops-agent/internal/config"
)

const (
	TrafficChainForward   = "HOSTOPS_TRAFFIC_FWD"
	TrafficChainOutput    = "HOSTOPS_TRAFFIC_OUT"
	TrafficSubchainPrefix = "HOTR_"

	trafficLogPrefixHead      = "HOTR:"
	defaultTrafficRatePerSec  = 10
	defaultTrafficRateBurst   = 20
	defaultTrafficEventsLimit = 500
	maxTrafficEventsLimit     = 2000
	maxTrafficIPsPerSide      = 20
	maxTrafficExpandedRules   = 64
	trafficSubChanBuffer      = 128
	trafficReconcileInterval  = 60 * time.Second
)

var (
	validTrafficRuleIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	validTrafficPortRe   = regexp.MustCompile(`^\d{1,5}(:\d{1,5})?$`)
	hotrPrefixRe         = regexp.MustCompile(`HOTR:([a-zA-Z0-9_-]{1,12}):([FO])\b`)
	tcpFlagTokens        = map[string]struct{}{
		"SYN": {},
		"ACK": {},
		"FIN": {},
		"RST": {},
		"PSH": {},
		"URG": {},
		"ECE": {},
		"CWR": {},
	}
)

type TrafficRule struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	Chain           string   `json:"chain"`                     // FORWARD | OUTPUT | BOTH
	SrcIPs          []string `json:"src_ips"`                   // source IPs or CIDRs (empty = Any)
	DstIPs          []string `json:"dst_ips"`                   // destination IPs or CIDRs (empty = Any)
	ExcludeSrcIPs   []string `json:"exclude_src_ips"`           // excluded source IPs or CIDRs
	ExcludeDstIPs   []string `json:"exclude_dst_ips"`           // excluded destination IPs or CIDRs
	Bidirectional   bool     `json:"bidirectional"`             // also match reverse Dst -> Src
	Direction       string   `json:"direction,omitempty"`       // legacy fallback: src | dst | both
	IPAddress       string   `json:"ip_address,omitempty"`      // legacy fallback
	IPVersion       int      `json:"ip_version,omitempty"`      // legacy summary
	Protocol        string   `json:"protocol"`                  // all | tcp | udp | icmp | icmpv6
	SrcPort         string   `json:"src_port"`                  // "" | "443" | "8000:8080"
	DstPort         string   `json:"dst_port"`                  // "" | "443" | "8000:8080"
	TrackMode       string   `json:"track_mode"`                // new_only | all_packets
	RateLimitPerSec int      `json:"rate_limit_per_sec"`
	RateLimitBurst  int      `json:"rate_limit_burst"`
}

type TrafficEvent struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	RuleID    string    `json:"rule_id"`
	RuleName  string    `json:"rule_name,omitempty"`
	Chain     string    `json:"chain"` // FORWARD | OUTPUT
	InIface   string    `json:"in_iface,omitempty"`
	OutIface  string    `json:"out_iface,omitempty"`
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	Proto     string    `json:"proto"`
	SrcPort   int       `json:"src_port,omitempty"`
	DstPort   int       `json:"dst_port,omitempty"`
	Length    int       `json:"length,omitempty"`
	TTL       int       `json:"ttl,omitempty"`
	TCPFlags  string    `json:"tcp_flags,omitempty"`
	RawLine   string    `json:"raw_line,omitempty"`
}

type TrafficStatus struct {
	Enabled        bool       `json:"enabled"`
	Available      bool       `json:"available"`
	IPv4Available  bool       `json:"ipv4_available"`
	IPv6Available  bool       `json:"ipv6_available"`
	ActiveRules    int        `json:"active_rules"`
	TotalRules     int        `json:"total_rules"`
	RulesHash      string     `json:"rules_hash"`
	BufferedEvents int        `json:"buffered_events"`
	TotalRecorded  uint64     `json:"total_recorded"`
	DroppedEvents  uint64     `json:"dropped_events"`
	LastSeq        uint64     `json:"last_seq"`
	LastSyncAt     *time.Time `json:"last_sync_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
}

type TrafficQuery struct {
	RuleID string
	Chain  string
	Proto  string
}

type TrafficSubscriber struct {
	id    uint64
	query TrafficQuery
	ch    chan TrafficEvent
}

func (s *TrafficSubscriber) C() <-chan TrafficEvent {
	return s.ch
}

type TrafficCommandRunner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type osCmdRunner struct{}

func (osCmdRunner) LookPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func (osCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	bin, err := (osCmdRunner{}).LookPath(name)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return out, fmt.Errorf("%w: %s", err, msg)
		}
		return out, err
	}
	return out, nil
}

type TrafficMonitor struct {
	mu      sync.RWMutex
	cfg     config.TrafficMonitorConfig
	enabled bool
	runner  TrafficCommandRunner

	iptablesPath  string
	ip6tablesPath string
	journalPath   string

	rules        []TrafficRule
	ruleByPrefix map[string]TrafficRule
	rulesHash    string
	lastSyncAt   *time.Time
	lastError    string

	ring          []TrafficEvent
	ringCap       int
	ringHead      int
	ringCount     int
	seq           atomic.Uint64
	totalRecorded atomic.Uint64
	droppedEvents atomic.Uint64

	subMu     sync.Mutex
	nextSubID uint64
	subs      map[uint64]*TrafficSubscriber

	stopOnce     sync.Once
	internalCh   chan struct{}
	stateNotify  chan struct{}
	streamCancel context.CancelFunc
	streamActive bool
}

func NewTrafficMonitor(cfg config.TrafficMonitorConfig) *TrafficMonitor {
	return NewTrafficMonitorWithRunner(cfg, osCmdRunner{})
}

func NewTrafficMonitorWithRunner(cfg config.TrafficMonitorConfig, runner TrafficCommandRunner) *TrafficMonitor {
	if runner == nil {
		runner = osCmdRunner{}
	}
	maxEvents := cfg.MaxEvents
	if maxEvents <= 0 {
		maxEvents = config.DefaultTrafficMonitorMaxEvents
	}
	stateFile := strings.TrimSpace(cfg.StateFile)
	if stateFile == "" {
		stateFile = config.DefaultTrafficMonitorStateFile
	}
	normCfg := config.TrafficMonitorConfig{
		Enabled:   cfg.Enabled,
		StateFile: stateFile,
		MaxEvents: maxEvents,
	}
	tm := &TrafficMonitor{
		cfg:          normCfg,
		enabled:      normCfg.EffectiveEnabled(),
		runner:       runner,
		ruleByPrefix: make(map[string]TrafficRule),
		rulesHash:    ComputeRulesHash(nil),
		ring:         make([]TrafficEvent, maxEvents),
		ringCap:      maxEvents,
		subs:         make(map[uint64]*TrafficSubscriber),
		internalCh:   make(chan struct{}),
		stateNotify:  make(chan struct{}, 1),
	}
	tm.detectBinariesLocked()
	return tm
}

func (m *TrafficMonitor) detectBinariesLocked() {
	if p, err := m.runner.LookPath("iptables"); err == nil {
		m.iptablesPath = p
	} else {
		m.iptablesPath = ""
	}
	if p, err := m.runner.LookPath("ip6tables"); err == nil {
		m.ip6tablesPath = p
	} else {
		m.ip6tablesPath = ""
	}
	if p, err := m.runner.LookPath("journalctl"); err == nil {
		m.journalPath = p
	} else {
		m.journalPath = ""
	}
}

func rulePrefix12(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

func normalizeIPOrCIDR(raw string) (string, int, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", 0, fmt.Errorf("empty ip_address entry")
	}
	if strings.Contains(val, "/") {
		pfx, err := netip.ParsePrefix(val)
		if err != nil {
			return "", 0, fmt.Errorf("invalid IP/CIDR %q: %w", val, err)
		}
		pfx = pfx.Masked()
		if pfx.Addr().Is4() {
			if pfx.Bits() == 32 {
				return pfx.Addr().String(), 4, nil
			}
			return pfx.String(), 4, nil
		}
		if pfx.Bits() == 128 {
			return pfx.Addr().String(), 6, nil
		}
		return pfx.String(), 6, nil
	}
	addr, err := netip.ParseAddr(val)
	if err != nil {
		return "", 0, fmt.Errorf("invalid IP %q: %w", val, err)
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String(), 4, nil
	}
	return addr.String(), 6, nil
}

func normalizeIPList(raw []string, field string) ([]string, []string, []string, error) {
	seen := make(map[string]struct{}, len(raw))
	all := make([]string, 0, len(raw))
	v4 := make([]string, 0, len(raw))
	v6 := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		norm, ver, err := normalizeIPOrCIDR(trimmed)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", field, err)
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		all = append(all, norm)
		if ver == 4 {
			v4 = append(v4, norm)
		} else {
			v6 = append(v6, norm)
		}
	}
	if len(all) > maxTrafficIPsPerSide {
		return nil, nil, nil, fmt.Errorf("%s supports at most %d IP/CIDR entries", field, maxTrafficIPsPerSide)
	}
	sort.Strings(all)
	sort.Strings(v4)
	sort.Strings(v6)
	return all, v4, v6, nil
}

type expandedTrafficSpec struct {
	SrcIP   string
	DstIP   string
	SrcPort string
	DstPort string
}

func splitIPsByVersion(ips []string) (v4 []string, v6 []string) {
	for _, entry := range ips {
		_, ver, err := normalizeIPOrCIDR(entry)
		if err != nil {
			continue
		}
		if ver == 4 {
			v4 = append(v4, entry)
		} else {
			v6 = append(v6, entry)
		}
	}
	return v4, v6
}

type trafficDirectionGroup struct {
	Specs      []expandedTrafficSpec
	ExcludeSrc []string
	ExcludeDst []string
	Reverse    bool
}

type familyRulePlan struct {
	Groups []trafficDirectionGroup
}

type fullSpecDedupKey struct {
	SrcIP   string
	DstIP   string
	SrcPort string
	DstPort string
	ExSrc   string
	ExDst   string
}

func buildFamilyDirectionSpecs(
	incSrcFam []string,
	incDstFam []string,
	hasAnyIncSrc bool,
	hasAnyIncDst bool,
	srcPort string,
	dstPort string,
) []expandedTrafficSpec {
	if (hasAnyIncSrc && len(incSrcFam) == 0) || (hasAnyIncDst && len(incDstFam) == 0) || (len(incSrcFam) == 0 && len(incDstFam) == 0) {
		return nil
	}
	srcs := incSrcFam
	if len(srcs) == 0 {
		srcs = []string{""}
	}
	dsts := incDstFam
	if len(dsts) == 0 {
		dsts = []string{""}
	}
	out := make([]expandedTrafficSpec, 0, len(srcs)*len(dsts))
	for _, s := range srcs {
		for _, d := range dsts {
			out = append(out, expandedTrafficSpec{SrcIP: s, DstIP: d, SrcPort: srcPort, DstPort: dstPort})
		}
	}
	return out
}

func buildFamilyPlan(
	incSrcFam []string,
	incDstFam []string,
	exSrcFam []string,
	exDstFam []string,
	hasAnyIncSrc bool,
	hasAnyIncDst bool,
	srcPort string,
	dstPort string,
	bidirectional bool,
) familyRulePlan {
	var fwdSpecs, revSpecs []expandedTrafficSpec
	if hasAnyIncSrc || hasAnyIncDst {
		fwdSpecs = buildFamilyDirectionSpecs(incSrcFam, incDstFam, hasAnyIncSrc, hasAnyIncDst, srcPort, dstPort)
		if bidirectional && len(fwdSpecs) > 0 {
			revSpecs = buildFamilyDirectionSpecs(incDstFam, incSrcFam, hasAnyIncDst, hasAnyIncSrc, dstPort, srcPort)
		}
	} else if len(exSrcFam) > 0 || len(exDstFam) > 0 {
		fwdSpecs = []expandedTrafficSpec{{SrcPort: srcPort, DstPort: dstPort}}
		if bidirectional {
			revSpecs = []expandedTrafficSpec{{SrcPort: dstPort, DstPort: srcPort}}
		}
	}

	seen := make(map[fullSpecDedupKey]struct{})
	dedupSpecs := func(candidates []expandedTrafficSpec, exSrc, exDst []string) []expandedTrafficSpec {
		exSrcKey := strings.Join(exSrc, ",")
		exDstKey := strings.Join(exDst, ",")
		kept := make([]expandedTrafficSpec, 0, len(candidates))
		for _, sp := range candidates {
			k := fullSpecDedupKey{
				SrcIP:   sp.SrcIP,
				DstIP:   sp.DstIP,
				SrcPort: sp.SrcPort,
				DstPort: sp.DstPort,
				ExSrc:   exSrcKey,
				ExDst:   exDstKey,
			}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			kept = append(kept, sp)
		}
		return kept
	}

	var plan familyRulePlan
	if len(fwdSpecs) > 0 {
		keptFwd := dedupSpecs(fwdSpecs, exSrcFam, exDstFam)
		if len(keptFwd) > 0 {
			plan.Groups = append(plan.Groups, trafficDirectionGroup{
				Specs:      keptFwd,
				ExcludeSrc: exSrcFam,
				ExcludeDst: exDstFam,
				Reverse:    false,
			})
		}
	}
	if len(revSpecs) > 0 {
		keptRev := dedupSpecs(revSpecs, exDstFam, exSrcFam)
		if len(keptRev) > 0 {
			plan.Groups = append(plan.Groups, trafficDirectionGroup{
				Specs:      keptRev,
				ExcludeSrc: exDstFam,
				ExcludeDst: exSrcFam,
				Reverse:    true,
			})
		}
	}
	return plan
}

func expandRulePlans(r TrafficRule) (familyRulePlan, familyRulePlan, error) {
	srcV4, srcV6 := splitIPsByVersion(r.SrcIPs)
	dstV4, dstV6 := splitIPsByVersion(r.DstIPs)
	exSrcV4, exSrcV6 := splitIPsByVersion(r.ExcludeSrcIPs)
	exDstV4, exDstV6 := splitIPsByVersion(r.ExcludeDstIPs)

	hasIncSrc := len(r.SrcIPs) > 0
	hasIncDst := len(r.DstIPs) > 0

	if r.Protocol == "icmp" && (len(srcV6) > 0 || len(dstV6) > 0 || len(exSrcV6) > 0 || len(exDstV6) > 0) {
		return familyRulePlan{}, familyRulePlan{}, fmt.Errorf("icmp protocol requires IPv4 addresses only")
	}
	if r.Protocol == "icmpv6" && (len(srcV4) > 0 || len(dstV4) > 0 || len(exSrcV4) > 0 || len(exDstV4) > 0) {
		return familyRulePlan{}, familyRulePlan{}, fmt.Errorf("icmpv6 protocol requires IPv6 addresses only")
	}

	var v4Plan, v6Plan familyRulePlan
	if r.Protocol != "icmpv6" {
		v4Plan = buildFamilyPlan(srcV4, dstV4, exSrcV4, exDstV4, hasIncSrc, hasIncDst, r.SrcPort, r.DstPort, r.Bidirectional)
	}
	if r.Protocol != "icmp" {
		v6Plan = buildFamilyPlan(srcV6, dstV6, exSrcV6, exDstV6, hasIncSrc, hasIncDst, r.SrcPort, r.DstPort, r.Bidirectional)
	}

	total := 0
	for _, g := range v4Plan.Groups {
		total += len(g.Specs)
	}
	for _, g := range v6Plan.Groups {
		total += len(g.Specs)
	}
	if total == 0 {
		return familyRulePlan{}, familyRulePlan{}, fmt.Errorf("rule produces no valid IPv4/IPv6 match pairs (check IP version alignment)")
	}
	if total > maxTrafficExpandedRules {
		return familyRulePlan{}, familyRulePlan{}, fmt.Errorf("rule expands to %d iptables entries, exceeding maximum %d", total, maxTrafficExpandedRules)
	}
	return v4Plan, v6Plan, nil
}

func ValidateAndNormalizeTrafficRule(r TrafficRule) (TrafficRule, error) {
	r.ID = strings.TrimSpace(r.ID)
	if !validTrafficRuleIDRe.MatchString(r.ID) {
		return TrafficRule{}, fmt.Errorf("invalid rule id %q", r.ID)
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		r.Name = r.ID
	}
	if len(r.Name) > 128 || strings.ContainsAny(r.Name, "\r\n\x00") {
		return TrafficRule{}, fmt.Errorf("invalid rule name")
	}

	r.Chain = strings.ToUpper(strings.TrimSpace(r.Chain))
	switch r.Chain {
	case "FORWARD", "OUTPUT", "BOTH":
	default:
		return TrafficRule{}, fmt.Errorf("invalid chain %q", r.Chain)
	}

	// Backward compatibility: convert legacy ip_address + direction if src_ips & dst_ips are both empty.
	rawLegacyIP := strings.TrimSpace(r.IPAddress)
	rawLegacyDir := strings.ToLower(strings.TrimSpace(r.Direction))
	if len(r.SrcIPs) == 0 && len(r.DstIPs) == 0 && rawLegacyIP != "" {
		switch rawLegacyDir {
		case "src":
			r.SrcIPs = []string{rawLegacyIP}
			r.DstIPs = []string{}
		case "dst":
			r.SrcIPs = []string{}
			r.DstIPs = []string{rawLegacyIP}
		case "", "both":
			r.SrcIPs = []string{}
			r.DstIPs = []string{rawLegacyIP}
			r.Bidirectional = true
		default:
			return TrafficRule{}, fmt.Errorf("invalid direction %q", r.Direction)
		}
	}

	srcAll, srcV4, srcV6, err := normalizeIPList(r.SrcIPs, "src_ips")
	if err != nil {
		return TrafficRule{}, err
	}
	dstAll, dstV4, dstV6, err := normalizeIPList(r.DstIPs, "dst_ips")
	if err != nil {
		return TrafficRule{}, err
	}
	exSrcAll, exSrcV4, exSrcV6, err := normalizeIPList(r.ExcludeSrcIPs, "exclude_src_ips")
	if err != nil {
		return TrafficRule{}, err
	}
	exDstAll, exDstV4, exDstV6, err := normalizeIPList(r.ExcludeDstIPs, "exclude_dst_ips")
	if err != nil {
		return TrafficRule{}, err
	}
	if len(srcAll) == 0 && len(dstAll) == 0 && len(exSrcAll) == 0 && len(exDstAll) == 0 {
		return TrafficRule{}, fmt.Errorf("at least one IP/CIDR must be specified in src_ips, dst_ips, exclude_src_ips, or exclude_dst_ips")
	}
	r.SrcIPs = srcAll
	r.DstIPs = dstAll
	r.ExcludeSrcIPs = exSrcAll
	r.ExcludeDstIPs = exDstAll

	r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
	if r.Protocol == "" {
		r.Protocol = "all"
	}
	switch r.Protocol {
	case "all", "tcp", "udp", "icmp", "icmpv6":
	default:
		return TrafficRule{}, fmt.Errorf("invalid protocol %q", r.Protocol)
	}

	r.SrcPort = strings.TrimSpace(r.SrcPort)
	r.DstPort = strings.TrimSpace(r.DstPort)
	if r.SrcPort != "" || r.DstPort != "" {
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return TrafficRule{}, fmt.Errorf("ports can only be set for tcp or udp protocol")
		}
		if err := validatePortSpec(r.SrcPort); err != nil {
			return TrafficRule{}, fmt.Errorf("invalid src_port: %w", err)
		}
		if err := validatePortSpec(r.DstPort); err != nil {
			return TrafficRule{}, fmt.Errorf("invalid dst_port: %w", err)
		}
	}

	if _, _, err := expandRulePlans(r); err != nil {
		return TrafficRule{}, err
	}

	// Populate legacy summary fields for compatibility
	switch {
	case len(dstAll) > 0:
		r.IPAddress = dstAll[0]
	case len(srcAll) > 0:
		r.IPAddress = srcAll[0]
	case len(exDstAll) > 0:
		r.IPAddress = exDstAll[0]
	default:
		r.IPAddress = exSrcAll[0]
	}
	hasV4 := len(srcV4) > 0 || len(dstV4) > 0 || len(exSrcV4) > 0 || len(exDstV4) > 0
	hasV6 := len(srcV6) > 0 || len(dstV6) > 0 || len(exSrcV6) > 0 || len(exDstV6) > 0
	if hasV6 && !hasV4 {
		r.IPVersion = 6
	} else {
		r.IPVersion = 4
	}
	if r.Bidirectional {
		r.Direction = "both"
	} else if len(srcAll) > 0 && len(dstAll) == 0 {
		r.Direction = "src"
	} else if len(dstAll) > 0 && len(srcAll) == 0 {
		r.Direction = "dst"
	} else {
		r.Direction = "both"
	}

	r.TrackMode = strings.ToLower(strings.TrimSpace(r.TrackMode))
	if r.TrackMode == "" {
		r.TrackMode = "new_only"
	}
	switch r.TrackMode {
	case "new_only", "all_packets":
	default:
		return TrafficRule{}, fmt.Errorf("invalid track_mode %q", r.TrackMode)
	}

	if r.RateLimitPerSec == 0 {
		r.RateLimitPerSec = defaultTrafficRatePerSec
	}
	if r.RateLimitPerSec < 1 || r.RateLimitPerSec > 1000 {
		return TrafficRule{}, fmt.Errorf("rate_limit_per_sec must be between 1 and 1000")
	}
	if r.RateLimitBurst == 0 {
		r.RateLimitBurst = defaultTrafficRateBurst
	}
	if r.RateLimitBurst < 1 || r.RateLimitBurst > 5000 {
		return TrafficRule{}, fmt.Errorf("rate_limit_burst must be between 1 and 5000")
	}

	return r, nil
}

func validatePortSpec(spec string) error {
	if spec == "" {
		return nil
	}
	if !validTrafficPortRe.MatchString(spec) {
		return fmt.Errorf("must be port (1-65535) or range (start:end)")
	}
	parts := strings.Split(spec, ":")
	start, err := strconv.Atoi(parts[0])
	if err != nil || start < 1 || start > 65535 {
		return fmt.Errorf("port out of range 1..65535")
	}
	if len(parts) == 2 {
		end, err := strconv.Atoi(parts[1])
		if err != nil || end < 1 || end > 65535 || start > end {
			return fmt.Errorf("invalid port range %q", spec)
		}
	}
	return nil
}

// canonicalTrafficRule keeps JSON fields in strict alphabetical key order
// so ComputeRulesHash produces identical output to Python's json.dumps(..., sort_keys=True).
type canonicalTrafficRule struct {
	Bidirectional   bool     `json:"bidirectional"`
	Chain           string   `json:"chain"`
	DstIPs          []string `json:"dst_ips"`
	DstPort         string   `json:"dst_port"`
	Enabled         bool     `json:"enabled"`
	ExcludeDstIPs   []string `json:"exclude_dst_ips"`
	ExcludeSrcIPs   []string `json:"exclude_src_ips"`
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Protocol        string   `json:"protocol"`
	RateLimitBurst  int      `json:"rate_limit_burst"`
	RateLimitPerSec int      `json:"rate_limit_per_sec"`
	SrcIPs          []string `json:"src_ips"`
	SrcPort         string   `json:"src_port"`
	TrackMode       string   `json:"track_mode"`
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	cp := make([]string, len(s))
	copy(cp, s)
	sort.Strings(cp)
	return cp
}

func ComputeRulesHash(rules []TrafficRule) string {
	sorted := make([]canonicalTrafficRule, 0, len(rules))
	for _, r := range rules {
		sorted = append(sorted, canonicalTrafficRule{
			Bidirectional:   r.Bidirectional,
			Chain:           r.Chain,
			DstIPs:          nonNilSlice(r.DstIPs),
			DstPort:         r.DstPort,
			Enabled:         r.Enabled,
			ExcludeDstIPs:   nonNilSlice(r.ExcludeDstIPs),
			ExcludeSrcIPs:   nonNilSlice(r.ExcludeSrcIPs),
			ID:              r.ID,
			Name:            r.Name,
			Protocol:        r.Protocol,
			RateLimitBurst:  r.RateLimitBurst,
			RateLimitPerSec: r.RateLimitPerSec,
			SrcIPs:          nonNilSlice(r.SrcIPs),
			SrcPort:         r.SrcPort,
			TrackMode:       r.TrackMode,
		})
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(sorted)
	raw := strings.TrimSuffix(buf.String(), "\n")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (m *TrafficMonitor) SyncRules(ctx context.Context, rules []TrafficRule) (TrafficStatus, error) {
	if !m.enabled {
		return m.Status(), fmt.Errorf("traffic monitor is disabled in agent config")
	}

	normalized := make([]TrafficRule, 0, len(rules))
	seenIDs := make(map[string]struct{}, len(rules))
	seenPrefixes := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		nr, err := ValidateAndNormalizeTrafficRule(r)
		if err != nil {
			return m.Status(), err
		}
		if _, dup := seenIDs[nr.ID]; dup {
			return m.Status(), fmt.Errorf("duplicate rule id %q", nr.ID)
		}
		pfx := rulePrefix12(nr.ID)
		if _, dup := seenPrefixes[pfx]; dup {
			return m.Status(), fmt.Errorf("duplicate rule prefix %q", pfx)
		}
		seenIDs[nr.ID] = struct{}{}
		seenPrefixes[pfx] = struct{}{}
		normalized = append(normalized, nr)
	}
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].ID < normalized[j].ID
	})

	m.mu.Lock()
	m.detectBinariesLocked()
	err := m.syncIptablesLocked(ctx, normalized)
	now := time.Now().UTC()
	m.rules = normalized
	m.ruleByPrefix = make(map[string]TrafficRule, len(normalized))
	for _, r := range normalized {
		m.ruleByPrefix[rulePrefix12(r.ID)] = r
	}
	m.rulesHash = ComputeRulesHash(normalized)
	m.lastSyncAt = &now
	if err != nil {
		m.lastError = err.Error()
	} else {
		m.lastError = ""
	}
	_ = m.saveStateFileLocked(normalized)
	status := m.statusLocked()
	m.mu.Unlock()

	m.notifyStateChange()
	return status, err
}

func (m *TrafficMonitor) notifyStateChange() {
	select {
	case m.stateNotify <- struct{}{}:
	default:
	}
}

type familyRuleBundle struct {
	rule TrafficRule
	plan familyRulePlan
}

func subchainName(ruleID, chainCode string, reverse bool) string {
	suffix := chainCode
	if reverse {
		suffix += "R"
	}
	return fmt.Sprintf("%s%s_%s", TrafficSubchainPrefix, rulePrefix12(ruleID), suffix)
}

func (m *TrafficMonitor) syncIptablesLocked(ctx context.Context, rules []TrafficRule) error {
	var errs []string
	for _, family := range []struct {
		version int
		bin     string
		label   string
	}{
		{4, m.iptablesPath, "iptables"},
		{6, m.ip6tablesPath, "ip6tables"},
	} {
		var fwdBundles, outBundles []familyRuleBundle
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			v4Plan, v6Plan, err := expandRulePlans(r)
			if err != nil {
				errs = append(errs, fmt.Sprintf("rule %s: %v", r.ID, err))
				continue
			}
			plan := v4Plan
			if family.version == 6 {
				plan = v6Plan
			}
			if len(plan.Groups) == 0 {
				continue
			}
			bundle := familyRuleBundle{rule: r, plan: plan}
			if r.Chain == "FORWARD" || r.Chain == "BOTH" {
				fwdBundles = append(fwdBundles, bundle)
			}
			if r.Chain == "OUTPUT" || r.Chain == "BOTH" {
				outBundles = append(outBundles, bundle)
			}
		}

		if family.bin == "" {
			if len(fwdBundles) > 0 || len(outBundles) > 0 {
				errs = append(errs, fmt.Sprintf("%s binary not available", family.label))
			}
			continue
		}

		activeSubchains := make(map[string]struct{})
		if err := m.syncChainFamilyLocked(ctx, family.bin, "FORWARD", TrafficChainForward, "F", fwdBundles, activeSubchains); err != nil {
			errs = append(errs, fmt.Sprintf("%s FORWARD: %v", family.label, err))
		}
		if err := m.syncChainFamilyLocked(ctx, family.bin, "OUTPUT", TrafficChainOutput, "O", outBundles, activeSubchains); err != nil {
			errs = append(errs, fmt.Sprintf("%s OUTPUT: %v", family.label, err))
		}
		if err := m.cleanupStaleSubchainsLocked(ctx, family.bin, activeSubchains); err != nil {
			errs = append(errs, fmt.Sprintf("%s subchain cleanup: %v", family.label, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *TrafficMonitor) syncSubchainLocked(
	ctx context.Context,
	bin string,
	subchain string,
	chainCode string,
	r TrafficRule,
	grp trafficDirectionGroup,
) error {
	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-N", subchain); err != nil {
		if !isChainExistsErr(err) {
			return fmt.Errorf("create subchain %s: %w", subchain, err)
		}
	}
	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-F", subchain); err != nil {
		return fmt.Errorf("flush subchain %s: %w", subchain, err)
	}
	for _, exS := range grp.ExcludeSrc {
		if _, err := m.runner.Run(ctx, bin, "-w", "5", "-A", subchain, "-s", exS, "-j", "RETURN"); err != nil {
			return fmt.Errorf("append exclude_src %s in %s: %w", exS, subchain, err)
		}
	}
	for _, exD := range grp.ExcludeDst {
		if _, err := m.runner.Run(ctx, bin, "-w", "5", "-A", subchain, "-d", exD, "-j", "RETURN"); err != nil {
			return fmt.Errorf("append exclude_dst %s in %s: %w", exD, subchain, err)
		}
	}
	prefix := fmt.Sprintf("%s%s:%s ", trafficLogPrefixHead, rulePrefix12(r.ID), chainCode)
	logArgs := []string{
		"-w", "5", "-A", subchain,
		"-m", "limit",
		"--limit", fmt.Sprintf("%d/sec", r.RateLimitPerSec),
		"--limit-burst", strconv.Itoa(r.RateLimitBurst),
		"-j", "LOG",
		"--log-prefix", prefix,
		"--log-level", "6",
	}
	if _, err := m.runner.Run(ctx, bin, logArgs...); err != nil {
		return fmt.Errorf("append LOG in %s: %w", subchain, err)
	}
	return nil
}

func (m *TrafficMonitor) cleanupStaleSubchainsLocked(
	ctx context.Context,
	bin string,
	activeSubchains map[string]struct{},
) error {
	out, err := m.runner.Run(ctx, bin, "-w", "5", "-S")
	if err != nil {
		return nil
	}
	var errs []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 || fields[0] != "-N" {
			continue
		}
		chName := fields[1]
		if !strings.HasPrefix(chName, TrafficSubchainPrefix) {
			continue
		}
		if _, active := activeSubchains[chName]; active {
			continue
		}
		if _, ferr := m.runner.Run(ctx, bin, "-w", "5", "-F", chName); ferr != nil && !isNoChainErr(ferr) {
			errs = append(errs, fmt.Sprintf("flush %s: %v", chName, ferr))
			continue
		}
		if _, xerr := m.runner.Run(ctx, bin, "-w", "5", "-X", chName); xerr != nil && !isNoChainErr(xerr) {
			errs = append(errs, fmt.Sprintf("delete %s: %v", chName, xerr))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *TrafficMonitor) syncChainFamilyLocked(
	ctx context.Context,
	bin string,
	parentChain string,
	customChain string,
	chainCode string,
	bundles []familyRuleBundle,
	activeSubchains map[string]struct{},
) error {
	if len(bundles) == 0 {
		return m.cleanupChainFamilyLocked(ctx, bin, parentChain, customChain)
	}

	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-N", customChain); err != nil {
		if !isChainExistsErr(err) {
			return fmt.Errorf("create chain %s: %w", customChain, err)
		}
	}
	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-F", customChain); err != nil {
		return fmt.Errorf("flush chain %s: %w", customChain, err)
	}

	for _, b := range bundles {
		for _, grp := range b.plan.Groups {
			targetSubchain := ""
			if len(grp.ExcludeSrc) > 0 || len(grp.ExcludeDst) > 0 {
				targetSubchain = subchainName(b.rule.ID, chainCode, grp.Reverse)
				activeSubchains[targetSubchain] = struct{}{}
				if err := m.syncSubchainLocked(ctx, bin, targetSubchain, chainCode, b.rule, grp); err != nil {
					return err
				}
			}
			for _, args := range buildRuleAppendArgs(customChain, chainCode, b.rule, grp.Specs, targetSubchain) {
				if _, err := m.runner.Run(ctx, bin, args...); err != nil {
					return fmt.Errorf("append rule %s: %w", b.rule.ID, err)
				}
			}
		}
	}

	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-C", parentChain, "-j", customChain); err != nil {
		if _, insErr := m.runner.Run(ctx, bin, "-w", "5", "-I", parentChain, "1", "-j", customChain); insErr != nil {
			return fmt.Errorf("insert jump %s -> %s: %w", parentChain, customChain, insErr)
		}
	}
	return nil
}

func (m *TrafficMonitor) cleanupChainFamilyLocked(ctx context.Context, bin, parentChain, customChain string) error {
	for i := 0; i < 10; i++ {
		if _, err := m.runner.Run(ctx, bin, "-w", "5", "-C", parentChain, "-j", customChain); err != nil {
			break
		}
		if _, err := m.runner.Run(ctx, bin, "-w", "5", "-D", parentChain, "-j", customChain); err != nil {
			return fmt.Errorf("delete jump %s -> %s: %w", parentChain, customChain, err)
		}
	}
	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-F", customChain); err != nil {
		if isNoChainErr(err) {
			return nil
		}
		return fmt.Errorf("flush chain %s: %w", customChain, err)
	}
	if _, err := m.runner.Run(ctx, bin, "-w", "5", "-X", customChain); err != nil {
		if isNoChainErr(err) {
			return nil
		}
		return fmt.Errorf("delete chain %s: %w", customChain, err)
	}
	return nil
}

func buildRuleAppendArgs(customChain, chainCode string, r TrafficRule, specs []expandedTrafficSpec, targetSubchain string) [][]string {
	prefix := fmt.Sprintf("%s%s:%s ", trafficLogPrefixHead, rulePrefix12(r.ID), chainCode)
	out := make([][]string, 0, len(specs))
	for _, sp := range specs {
		args := []string{"-w", "5", "-A", customChain}
		if r.Protocol != "all" {
			args = append(args, "-p", r.Protocol)
		}
		if sp.SrcIP != "" {
			args = append(args, "-s", sp.SrcIP)
		}
		if sp.DstIP != "" {
			args = append(args, "-d", sp.DstIP)
		}
		if r.Protocol == "tcp" || r.Protocol == "udp" {
			if sp.SrcPort != "" {
				args = append(args, "--sport", sp.SrcPort)
			}
			if sp.DstPort != "" {
				args = append(args, "--dport", sp.DstPort)
			}
		}
		if r.TrackMode == "new_only" && r.Protocol != "icmp" && r.Protocol != "icmpv6" {
			args = append(args, "-m", "conntrack", "--ctstate", "NEW")
		}
		if targetSubchain != "" {
			args = append(args, "-j", targetSubchain)
		} else {
			args = append(args,
				"-m", "limit",
				"--limit", fmt.Sprintf("%d/sec", r.RateLimitPerSec),
				"--limit-burst", strconv.Itoa(r.RateLimitBurst),
				"-j", "LOG",
				"--log-prefix", prefix,
				"--log-level", "6",
			)
		}
		out = append(out, args)
	}
	return out
}

func isChainExistsErr(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "chain already exists")
}

func isNoChainErr(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no chain/target/match") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "bad rule")
}

func (m *TrafficMonitor) saveStateFileLocked(rules []TrafficRule) error {
	path := strings.TrimSpace(m.cfg.StateFile)
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(map[string]any{"rules": rules}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".traffic_rules_*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (m *TrafficMonitor) loadStateFile() ([]TrafficRule, bool) {
	path := strings.TrimSpace(m.cfg.StateFile)
	if path == "" {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var doc struct {
		Rules []TrafficRule `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false
	}
	return doc.Rules, true
}

func (m *TrafficMonitor) Status() TrafficStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statusLocked()
}

func (m *TrafficMonitor) statusLocked() TrafficStatus {
	active := 0
	for _, r := range m.rules {
		if r.Enabled {
			active++
		}
	}
	v4 := m.iptablesPath != ""
	v6 := m.ip6tablesPath != ""
	return TrafficStatus{
		Enabled:        m.enabled,
		Available:      m.enabled && (v4 || v6) && m.journalPath != "",
		IPv4Available:  v4,
		IPv6Available:  v6,
		ActiveRules:    active,
		TotalRules:     len(m.rules),
		RulesHash:      m.rulesHash,
		BufferedEvents: m.ringCount,
		TotalRecorded:  m.totalRecorded.Load(),
		DroppedEvents:  m.droppedEvents.Load(),
		LastSeq:        m.seq.Load(),
		LastSyncAt:     m.lastSyncAt,
		LastError:      m.lastError,
	}
}

func (m *TrafficMonitor) Rules() []TrafficRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TrafficRule, len(m.rules))
	copy(out, m.rules)
	return out
}

func (m *TrafficMonitor) EventsSince(sinceSeq uint64, limit int) ([]TrafficEvent, TrafficStatus) {
	if limit <= 0 {
		limit = defaultTrafficEventsLimit
	}
	if limit > maxTrafficEventsLimit {
		limit = maxTrafficEventsLimit
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	all := m.snapshotRingLocked()
	var filtered []TrafficEvent
	for _, ev := range all {
		if ev.Seq > sinceSeq {
			filtered = append(filtered, ev)
			if len(filtered) >= limit {
				break
			}
		}
	}
	if filtered == nil {
		filtered = []TrafficEvent{}
	}
	return filtered, m.statusLocked()
}

func (m *TrafficMonitor) snapshotRingLocked() []TrafficEvent {
	if m.ringCount == 0 || m.ringCap == 0 {
		return nil
	}
	out := make([]TrafficEvent, 0, m.ringCount)
	start := (m.ringHead - m.ringCount + m.ringCap) % m.ringCap
	for i := 0; i < m.ringCount; i++ {
		idx := (start + i) % m.ringCap
		out = append(out, m.ring[idx])
	}
	return out
}

func (m *TrafficMonitor) pushEvent(ev TrafficEvent) {
	ev.Seq = m.seq.Add(1)
	m.mu.Lock()
	if m.ringCap > 0 {
		m.ring[m.ringHead] = ev
		m.ringHead = (m.ringHead + 1) % m.ringCap
		if m.ringCount < m.ringCap {
			m.ringCount++
		}
	}
	m.mu.Unlock()
	m.totalRecorded.Add(1)
	m.broadcast(ev)
}

func (m *TrafficMonitor) Subscribe(q TrafficQuery) *TrafficSubscriber {
	sub := &TrafficSubscriber{
		query: TrafficQuery{
			RuleID: strings.TrimSpace(q.RuleID),
			Chain:  strings.ToUpper(strings.TrimSpace(q.Chain)),
			Proto:  strings.ToUpper(strings.TrimSpace(q.Proto)),
		},
		ch: make(chan TrafficEvent, trafficSubChanBuffer),
	}
	m.subMu.Lock()
	m.nextSubID++
	sub.id = m.nextSubID
	m.subs[sub.id] = sub
	m.subMu.Unlock()
	return sub
}

func (m *TrafficMonitor) Unsubscribe(sub *TrafficSubscriber) {
	if sub == nil {
		return
	}
	m.subMu.Lock()
	delete(m.subs, sub.id)
	m.subMu.Unlock()
}

func (m *TrafficMonitor) broadcast(ev TrafficEvent) {
	m.subMu.Lock()
	defer m.subMu.Unlock()
	for _, sub := range m.subs {
		if !matchTrafficQuery(ev, sub.query) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			m.droppedEvents.Add(1)
		}
	}
}

func matchTrafficQuery(ev TrafficEvent, q TrafficQuery) bool {
	if q.RuleID != "" && ev.RuleID != q.RuleID {
		return false
	}
	if q.Chain != "" && q.Chain != "ALL" && !strings.EqualFold(ev.Chain, q.Chain) {
		return false
	}
	if q.Proto != "" && q.Proto != "ALL" && !strings.EqualFold(ev.Proto, q.Proto) {
		return false
	}
	return true
}

func ParseKernelLogLine(msg string, ts time.Time) (TrafficEvent, string, bool) {
	loc := hotrPrefixRe.FindStringSubmatchIndex(msg)
	if loc == nil {
		return TrafficEvent{}, "", false
	}
	prefixID := msg[loc[2]:loc[3]]
	chainCode := msg[loc[4]:loc[5]]
	chain := "FORWARD"
	if chainCode == "O" {
		chain = "OUTPUT"
	}

	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	ev := TrafficEvent{
		Timestamp: ts.UTC(),
		RuleID:    prefixID,
		Chain:     chain,
		RawLine:   strings.TrimSpace(msg),
	}

	rest := msg[loc[1]:]
	var flags []string
	for _, tok := range strings.Fields(rest) {
		if k, v, ok := strings.Cut(tok, "="); ok {
			switch k {
			case "IN":
				ev.InIface = v
			case "OUT":
				ev.OutIface = v
			case "SRC":
				ev.SrcIP = v
			case "DST":
				ev.DstIP = v
			case "LEN":
				if n, err := strconv.Atoi(v); err == nil {
					ev.Length = n
				}
			case "TTL", "HOPLIMIT":
				if n, err := strconv.Atoi(v); err == nil {
					ev.TTL = n
				}
			case "PROTO":
				ev.Proto = strings.ToUpper(v)
			case "SPT":
				if n, err := strconv.Atoi(v); err == nil {
					ev.SrcPort = n
				}
			case "DPT":
				if n, err := strconv.Atoi(v); err == nil {
					ev.DstPort = n
				}
			}
			continue
		}
		if _, isFlag := tcpFlagTokens[tok]; isFlag {
			flags = append(flags, tok)
		}
	}
	if ev.SrcIP == "" && ev.DstIP == "" {
		return TrafficEvent{}, "", false
	}
	if len(flags) > 0 {
		ev.TCPFlags = strings.Join(flags, ",")
	}
	return ev, prefixID, true
}

func (m *TrafficMonitor) HandleKernelLogMessage(msg string, ts time.Time) bool {
	ev, prefixID, ok := ParseKernelLogLine(msg, ts)
	if !ok {
		return false
	}
	m.mu.RLock()
	if rule, exists := m.ruleByPrefix[prefixID]; exists {
		ev.RuleID = rule.ID
		ev.RuleName = rule.Name
	}
	m.mu.RUnlock()
	m.pushEvent(ev)
	return true
}

func (m *TrafficMonitor) Run(stopCh <-chan struct{}) {
	if !m.enabled {
		return
	}

	if rules, ok := m.loadStateFile(); ok && len(rules) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, _ = m.SyncRules(ctx, rules)
		cancel()
	}

	ticker := time.NewTicker(trafficReconcileInterval)
	defer ticker.Stop()

	m.syncLogReaderState()
	defer m.stopLogReader()

	for {
		select {
		case <-stopCh:
			m.stopLogReader()
			return
		case <-m.internalCh:
			m.stopLogReader()
			return
		case <-m.stateNotify:
			m.syncLogReaderState()
		case <-ticker.C:
			m.reconcileJumps()
			m.syncLogReaderState()
		}
	}
}

func (m *TrafficMonitor) Stop() {
	m.stopOnce.Do(func() {
		close(m.internalCh)
	})
}

func (m *TrafficMonitor) reconcileJumps() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rules) == 0 {
		return
	}
	m.detectBinariesLocked()

	hasV4Fwd, hasV4Out := false, false
	hasV6Fwd, hasV6Out := false, false
	for _, r := range m.rules {
		if !r.Enabled {
			continue
		}
		v4Plan, v6Plan, err := expandRulePlans(r)
		if err != nil {
			continue
		}
		if len(v4Plan.Groups) > 0 {
			if r.Chain == "FORWARD" || r.Chain == "BOTH" {
				hasV4Fwd = true
			}
			if r.Chain == "OUTPUT" || r.Chain == "BOTH" {
				hasV4Out = true
			}
		}
		if len(v6Plan.Groups) > 0 {
			if r.Chain == "FORWARD" || r.Chain == "BOTH" {
				hasV6Fwd = true
			}
			if r.Chain == "OUTPUT" || r.Chain == "BOTH" {
				hasV6Out = true
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	needsResync := false
	checkJump := func(bin, parent, custom string) {
		if bin == "" {
			return
		}
		if _, err := m.runner.Run(ctx, bin, "-w", "5", "-C", parent, "-j", custom); err != nil {
			needsResync = true
		}
	}
	if hasV4Fwd {
		checkJump(m.iptablesPath, "FORWARD", TrafficChainForward)
	}
	if hasV4Out {
		checkJump(m.iptablesPath, "OUTPUT", TrafficChainOutput)
	}
	if hasV6Fwd {
		checkJump(m.ip6tablesPath, "FORWARD", TrafficChainForward)
	}
	if hasV6Out {
		checkJump(m.ip6tablesPath, "OUTPUT", TrafficChainOutput)
	}
	if needsResync {
		_ = m.syncIptablesLocked(ctx, m.rules)
	}
}

func (m *TrafficMonitor) syncLogReaderState() {
	m.mu.Lock()
	shouldRun := m.enabled && m.journalPath != "" && m.hasActiveRulesLocked()
	alreadyRunning := m.streamActive
	if shouldRun && !alreadyRunning {
		ctx, cancel := context.WithCancel(context.Background())
		m.streamCancel = cancel
		m.streamActive = true
		journalBin := m.journalPath
		m.mu.Unlock()
		go m.runJournalStream(ctx, journalBin)
		return
	}
	if !shouldRun && alreadyRunning {
		cancel := m.streamCancel
		m.streamCancel = nil
		m.streamActive = false
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return
	}
	m.mu.Unlock()
}

func (m *TrafficMonitor) stopLogReader() {
	m.mu.Lock()
	cancel := m.streamCancel
	m.streamCancel = nil
	m.streamActive = false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *TrafficMonitor) hasActiveRulesLocked() bool {
	for _, r := range m.rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

func (m *TrafficMonitor) runJournalStream(ctx context.Context, journalBin string) {
	for {
		if ctx.Err() != nil {
			return
		}
		_ = m.streamJournalOnce(ctx, journalBin)
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (m *TrafficMonitor) streamJournalOnce(ctx context.Context, journalBin string) error {
	cmd := exec.CommandContext(ctx, journalBin, "-k", "-f", "-o", "json", "--lines=0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		_ = cmd.Wait()
	}()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 32*1024), 1024*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var doc struct {
			Message           any    `json:"MESSAGE"`
			RealtimeTimestamp string `json:"__REALTIME_TIMESTAMP"`
		}
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			continue
		}
		msg, ok := doc.Message.(string)
		if !ok || !strings.Contains(msg, trafficLogPrefixHead) {
			continue
		}
		ts := time.Now().UTC()
		if usec, err := strconv.ParseInt(doc.RealtimeTimestamp, 10, 64); err == nil && usec > 0 {
			ts = time.UnixMicro(usec).UTC()
		}
		m.HandleKernelLogMessage(msg, ts)
	}
	return scanner.Err()
}
