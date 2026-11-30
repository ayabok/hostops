package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const cephSummaryCacheTTL = 15 * time.Second

var sensitiveCephConfSubstrings = []string{
	"KEY",
	"SECRET",
	"PASS",
	"TOKEN",
	"KEYRING",
}

type CephTelemetrySummary struct {
	Available   bool    `json:"available"`
	FSID        string  `json:"fsid,omitempty"`
	Health      string  `json:"health"` // HEALTH_OK | HEALTH_WARN | HEALTH_ERR
	ChecksCount int     `json:"checks_count"`
	MonCount    int     `json:"mon_count"`
	QuorumCount int     `json:"quorum_count"`
	OSDsTotal   int     `json:"osds_total"`
	OSDsUp      int     `json:"osds_up"`
	OSDsIn      int     `json:"osds_in"`
	PGsTotal    int     `json:"pgs_total"`
	UsedPercent float64 `json:"used_percent"`
}

type CephHealthCheck struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

type CephClusterSummary struct {
	FSID             string            `json:"fsid,omitempty"`
	Health           string            `json:"health"`
	HealthChecks     []CephHealthCheck `json:"health_checks"`
	MonCount         int               `json:"mon_count"`
	QuorumNames      []string          `json:"quorum_names"`
	MgrActive        string            `json:"mgr_active,omitempty"`
	MgrStandbys      []string          `json:"mgr_standbys,omitempty"`
	OSDsTotal        int               `json:"osds_total"`
	OSDsUp           int               `json:"osds_up"`
	OSDsIn           int               `json:"osds_in"`
	OSDFull          bool              `json:"osd_full,omitempty"`
	OSDNearFull      bool              `json:"osd_nearfull,omitempty"`
	PGsTotal         int               `json:"pgs_total"`
	PGStates         map[string]int    `json:"pg_states,omitempty"`
	BytesTotal       uint64            `json:"bytes_total"`
	BytesUsed        uint64            `json:"bytes_used"`
	BytesAvail       uint64            `json:"bytes_avail"`
	UsedPercent      float64           `json:"used_percent"`
	ReadBps          float64           `json:"read_bps"`
	WriteBps         float64           `json:"write_bps"`
	ReadIOPS         float64           `json:"read_iops"`
	WriteIOPS        float64           `json:"write_iops"`
	RecoveringBps    float64           `json:"recovering_bps"`
	DegradedObjects  int64             `json:"degraded_objects,omitempty"`
	MisplacedObjects int64             `json:"misplaced_objects,omitempty"`
}

type CephOSDInfo struct {
	ID          int     `json:"id"`
	Name        string  `json:"name"`
	Host        string  `json:"host,omitempty"`
	DeviceClass string  `json:"device_class,omitempty"`
	Status      string  `json:"status"` // up | down
	In          bool    `json:"in"`
	Weight      float64 `json:"weight"`
	CrushWeight float64 `json:"crush_weight"`
	TotalBytes  uint64  `json:"total_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	AvailBytes  uint64  `json:"avail_bytes"`
	UsedPercent float64 `json:"used_percent"`
	PGs         int     `json:"pgs"`
}

type CephPoolInfo struct {
	ID            int      `json:"id"`
	Name          string   `json:"name"`
	Type          string   `json:"type"` // replicated | erasure
	Size          int      `json:"size"`
	MinSize       int      `json:"min_size"`
	PGNum         int      `json:"pg_num"`
	PGPNum        int      `json:"pgp_num"`
	AutoscaleMode string   `json:"autoscale_mode,omitempty"`
	CrushRule     int      `json:"crush_rule"`
	Applications  []string `json:"applications,omitempty"`
	StoredBytes   uint64   `json:"stored_bytes"`
	UsedBytes     uint64   `json:"used_bytes"`
	MaxAvailBytes uint64   `json:"max_avail_bytes"`
	UsedPercent   float64  `json:"used_percent"`
	Objects       uint64   `json:"objects"`
}

type CephMonitorInfo struct {
	Name     string `json:"name"`
	Addr     string `json:"addr,omitempty"`
	Rank     int    `json:"rank"`
	InQuorum bool   `json:"in_quorum"`
}

type CephSnapshot struct {
	Available   bool                `json:"available"`
	Reason      string              `json:"reason,omitempty"`
	CollectedAt time.Time           `json:"collected_at"`
	Summary     *CephClusterSummary `json:"summary,omitempty"`
	OSDs        []CephOSDInfo       `json:"osds"`
	Pools       []CephPoolInfo      `json:"pools"`
	Monitors    []CephMonitorInfo   `json:"monitors"`
	Config      map[string]string   `json:"config,omitempty"`
}

type CephCollector struct {
	cephBin    string
	confPaths  []string
	cmdRunner  func(ctx context.Context, name string, args ...string) ([]byte, error)
	statFn     func(string) (os.FileInfo, error)
	readFileFn func(string) ([]byte, error)

	summaryMu     sync.Mutex
	cachedSummary *CephTelemetrySummary
	cachedAt      time.Time
}

func NewCephCollector() *CephCollector {
	return &CephCollector{
		cephBin:    resolveExecutable("/usr/bin/ceph", "ceph"),
		confPaths:  []string{"/etc/ceph/ceph.conf", "/etc/pve/ceph.conf"},
		cmdRunner:  defaultLimitedCmdRunner,
		statFn:     os.Stat,
		readFileFn: os.ReadFile,
	}
}

func (c *CephCollector) findConfPath() string {
	if c == nil {
		return ""
	}
	for _, p := range c.confPaths {
		if fi, err := c.statFn(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

func (c *CephCollector) availableCheck() (string, error) {
	if c == nil {
		return "", fmt.Errorf("ceph collector uninitialized")
	}
	if strings.TrimSpace(c.cephBin) == "" {
		return "", fmt.Errorf("ceph binary not found")
	}
	conf := c.findConfPath()
	if conf == "" {
		return "", fmt.Errorf("ceph.conf not found in %s", strings.Join(c.confPaths, ", "))
	}
	return conf, nil
}

func (c *CephCollector) cephJSON(ctx context.Context, args ...string) ([]byte, error) {
	fullArgs := append(append([]string(nil), args...), "-f", "json")
	return c.cmdRunner(ctx, c.cephBin, fullArgs...)
}

type cephStatusRaw struct {
	FSID   string `json:"fsid"`
	Health struct {
		Status string `json:"status"`
		Checks map[string]struct {
			Severity string `json:"severity"`
			Summary  struct {
				Message string `json:"message"`
			} `json:"summary"`
		} `json:"checks"`
	} `json:"health"`
	MonMap struct {
		Mons []struct {
			Rank       int    `json:"rank"`
			Name       string `json:"name"`
			Addr       string `json:"addr"`
			PublicAddr string `json:"public_addr"`
		} `json:"mons"`
	} `json:"monmap"`
	QuorumNames []string        `json:"quorum_names"`
	Quorum      []int           `json:"quorum"`
	MgrMap      struct {
		ActiveName string `json:"active_name"`
		Standbys   []struct {
			Name string `json:"name"`
		} `json:"standbys"`
	} `json:"mgrmap"`
	OSDMap json.RawMessage `json:"osdmap"`
	PGMap  struct {
		NumPGs     int     `json:"num_pgs"`
		PGsByState []struct {
			StateName string `json:"state_name"`
			Count     int    `json:"count"`
		} `json:"pgs_by_state"`
		BytesTotal            uint64  `json:"bytes_total"`
		BytesUsed             uint64  `json:"bytes_used"`
		BytesAvail            uint64  `json:"bytes_avail"`
		ReadBytesSec          float64 `json:"read_bytes_sec"`
		WriteBytesSec         float64 `json:"write_bytes_sec"`
		ReadOpPerSec          float64 `json:"read_op_per_sec"`
		WriteOpPerSec         float64 `json:"write_op_per_sec"`
		RecoveringBytesPerSec float64 `json:"recovering_bytes_per_sec"`
		DegradedObjects       int64   `json:"degraded_objects"`
		MisplacedObjects      int64   `json:"misplaced_objects"`
	} `json:"pgmap"`
}

type cephOSDMapFields struct {
	NumOSDs   int  `json:"num_osds"`
	NumUpOSDs int  `json:"num_up_osds"`
	NumInOSDs int  `json:"num_in_osds"`
	Full      bool `json:"full"`
	NearFull  bool `json:"nearfull"`
}

func parseCephOSDMap(raw json.RawMessage) cephOSDMapFields {
	var flat cephOSDMapFields
	if len(raw) == 0 {
		return flat
	}
	_ = json.Unmarshal(raw, &flat)
	if flat.NumOSDs == 0 && flat.NumUpOSDs == 0 && flat.NumInOSDs == 0 {
		var nested struct {
			OSDMap cephOSDMapFields `json:"osdmap"`
		}
		if json.Unmarshal(raw, &nested) == nil {
			return nested.OSDMap
		}
	}
	return flat
}

type cephOSDDfTreeRaw struct {
	Nodes []struct {
		ID          int     `json:"id"`
		Name        string  `json:"name"`
		Type        string  `json:"type"`
		DeviceClass string  `json:"device_class"`
		Status      string  `json:"status"`
		Reweight    float64 `json:"reweight"`
		CrushWeight float64 `json:"crush_weight"`
		KB          uint64  `json:"kb"`
		KBUsed      uint64  `json:"kb_used"`
		KBAvail     uint64  `json:"kb_avail"`
		Utilization float64 `json:"utilization"`
		PGs         int     `json:"pgs"`
		Children    []int   `json:"children"`
	} `json:"nodes"`
}

type cephDfRaw struct {
	Stats struct {
		TotalBytes      uint64 `json:"total_bytes"`
		TotalUsedBytes  uint64 `json:"total_used_bytes"`
		TotalAvailBytes uint64 `json:"total_avail_bytes"`
	} `json:"stats"`
	Pools []struct {
		Name  string `json:"name"`
		ID    int    `json:"id"`
		Stats struct {
			Stored      uint64  `json:"stored"`
			Objects     uint64  `json:"objects"`
			BytesUsed   uint64  `json:"bytes_used"`
			PercentUsed float64 `json:"percent_used"`
			MaxAvail    uint64  `json:"max_avail"`
		} `json:"stats"`
	} `json:"pools"`
}

type cephPoolDetailRaw struct {
	PoolID              int            `json:"pool_id"`
	PoolName            string         `json:"pool_name"`
	Type                any            `json:"type"`
	Size                int            `json:"size"`
	MinSize             int            `json:"min_size"`
	PGNum               int            `json:"pg_num"`
	PGPNum              int            `json:"pg_placement_num"`
	AutoscaleMode       string         `json:"pg_autoscale_mode"`
	CrushRule           int            `json:"crush_rule"`
	ApplicationMetadata map[string]any `json:"application_metadata"`
}

// Summary returns a lightweight Ceph telemetry summary cached for 15s, or nil on non-Ceph hosts.
func (c *CephCollector) Summary(ctx context.Context) *CephTelemetrySummary {
	if _, err := c.availableCheck(); err != nil {
		c.summaryMu.Lock()
		c.cachedSummary = nil
		c.cachedAt = time.Time{}
		c.summaryMu.Unlock()
		return nil
	}

	pNow := time.Now()
	c.summaryMu.Lock()
	if c.cachedSummary != nil && pNow.Sub(c.cachedAt) < cephSummaryCacheTTL {
		cp := *c.cachedSummary
		c.summaryMu.Unlock()
		return &cp
	}
	c.summaryMu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	raw, err := c.cephJSON(reqCtx, "status")
	if err != nil {
		return nil
	}
	var st cephStatusRaw
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}
	osdMap := parseCephOSDMap(st.OSDMap)
	var usedPct float64
	if st.PGMap.BytesTotal > 0 {
		usedPct = (float64(st.PGMap.BytesUsed) / float64(st.PGMap.BytesTotal)) * 100.0
	}
	quorumCnt := len(st.QuorumNames)
	if quorumCnt == 0 {
		quorumCnt = len(st.Quorum)
	}

	sum := &CephTelemetrySummary{
		Available:   true,
		FSID:        st.FSID,
		Health:      st.Health.Status,
		ChecksCount: len(st.Health.Checks),
		MonCount:    len(st.MonMap.Mons),
		QuorumCount: quorumCnt,
		OSDsTotal:   osdMap.NumOSDs,
		OSDsUp:      osdMap.NumUpOSDs,
		OSDsIn:      osdMap.NumInOSDs,
		PGsTotal:    st.PGMap.NumPGs,
		UsedPercent: usedPct,
	}

	c.summaryMu.Lock()
	c.cachedSummary = sum
	c.cachedAt = time.Now()
	cp := *sum
	c.summaryMu.Unlock()
	return &cp
}

func (c *CephCollector) Collect(ctx context.Context) CephSnapshot {
	now := time.Now().UTC()
	snap := CephSnapshot{
		CollectedAt: now,
		OSDs:        []CephOSDInfo{},
		Pools:       []CephPoolInfo{},
		Monitors:    []CephMonitorInfo{},
	}
	confPath, err := c.availableCheck()
	if err != nil {
		snap.Reason = err.Error()
		return snap
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var statusBytes, treeBytes, dfBytes, poolDetailBytes []byte
	var statusErr, treeErr, dfErr, poolErr error

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		statusBytes, statusErr = c.cephJSON(reqCtx, "status")
	}()
	go func() {
		defer wg.Done()
		treeBytes, treeErr = c.cephJSON(reqCtx, "osd", "df", "tree")
	}()
	go func() {
		defer wg.Done()
		dfBytes, dfErr = c.cephJSON(reqCtx, "df")
	}()
	go func() {
		defer wg.Done()
		poolDetailBytes, poolErr = c.cephJSON(reqCtx, "osd", "pool", "ls", "detail")
	}()
	wg.Wait()

	if statusErr != nil {
		snap.Reason = fmt.Sprintf("ceph status failed: %v", statusErr)
		return snap
	}

	var st cephStatusRaw
	if err := json.Unmarshal(statusBytes, &st); err != nil {
		snap.Reason = fmt.Sprintf("parse ceph status: %v", err)
		return snap
	}

	snap.Available = true
	osdMap := parseCephOSDMap(st.OSDMap)

	checks := make([]CephHealthCheck, 0, len(st.Health.Checks))
	for code, chk := range st.Health.Checks {
		checks = append(checks, CephHealthCheck{
			Code:     code,
			Severity: chk.Severity,
			Summary:  chk.Summary.Message,
		})
	}
	sort.Slice(checks, func(i, j int) bool {
		return checks[i].Code < checks[j].Code
	})

	pgStates := make(map[string]int, len(st.PGMap.PGsByState))
	for _, ps := range st.PGMap.PGsByState {
		pgStates[ps.StateName] = ps.Count
	}

	standbys := make([]string, 0, len(st.MgrMap.Standbys))
	for _, sb := range st.MgrMap.Standbys {
		if sb.Name != "" {
			standbys = append(standbys, sb.Name)
		}
	}
	sort.Strings(standbys)

	var dfRaw cephDfRaw
	if dfErr == nil {
		_ = json.Unmarshal(dfBytes, &dfRaw)
	}

	bytesTotal := st.PGMap.BytesTotal
	bytesUsed := st.PGMap.BytesUsed
	bytesAvail := st.PGMap.BytesAvail
	if bytesTotal == 0 && dfRaw.Stats.TotalBytes > 0 {
		bytesTotal = dfRaw.Stats.TotalBytes
		bytesUsed = dfRaw.Stats.TotalUsedBytes
		bytesAvail = dfRaw.Stats.TotalAvailBytes
	}
	var usedPct float64
	if bytesTotal > 0 {
		usedPct = (float64(bytesUsed) / float64(bytesTotal)) * 100.0
	}

	snap.Summary = &CephClusterSummary{
		FSID:             st.FSID,
		Health:           st.Health.Status,
		HealthChecks:     checks,
		MonCount:         len(st.MonMap.Mons),
		QuorumNames:      st.QuorumNames,
		MgrActive:        st.MgrMap.ActiveName,
		MgrStandbys:      standbys,
		OSDsTotal:        osdMap.NumOSDs,
		OSDsUp:           osdMap.NumUpOSDs,
		OSDsIn:           osdMap.NumInOSDs,
		OSDFull:          osdMap.Full,
		OSDNearFull:      osdMap.NearFull,
		PGsTotal:         st.PGMap.NumPGs,
		PGStates:         pgStates,
		BytesTotal:       bytesTotal,
		BytesUsed:        bytesUsed,
		BytesAvail:       bytesAvail,
		UsedPercent:      usedPct,
		ReadBps:          st.PGMap.ReadBytesSec,
		WriteBps:         st.PGMap.WriteBytesSec,
		ReadIOPS:         st.PGMap.ReadOpPerSec,
		WriteIOPS:        st.PGMap.WriteOpPerSec,
		RecoveringBps:    st.PGMap.RecoveringBytesPerSec,
		DegradedObjects:  st.PGMap.DegradedObjects,
		MisplacedObjects: st.PGMap.MisplacedObjects,
	}

	quorumSet := make(map[string]bool, len(st.QuorumNames))
	for _, qn := range st.QuorumNames {
		quorumSet[qn] = true
	}
	quorumRankSet := make(map[int]bool, len(st.Quorum))
	for _, qr := range st.Quorum {
		quorumRankSet[qr] = true
	}
	for _, m := range st.MonMap.Mons {
		addr := m.PublicAddr
		if addr == "" {
			addr = m.Addr
		}
		inQ := quorumSet[m.Name] || quorumRankSet[m.Rank]
		snap.Monitors = append(snap.Monitors, CephMonitorInfo{
			Name:     m.Name,
			Addr:     addr,
			Rank:     m.Rank,
			InQuorum: inQ,
		})
	}
	sort.Slice(snap.Monitors, func(i, j int) bool {
		return snap.Monitors[i].Rank < snap.Monitors[j].Rank
	})

	if treeErr == nil {
		var tree cephOSDDfTreeRaw
		if json.Unmarshal(treeBytes, &tree) == nil {
			hostByChild := make(map[int]string)
			for _, node := range tree.Nodes {
				if strings.EqualFold(node.Type, "host") {
					for _, childID := range node.Children {
						hostByChild[childID] = node.Name
					}
				}
			}
			for _, node := range tree.Nodes {
				if !strings.EqualFold(node.Type, "osd") {
					continue
				}
				snap.OSDs = append(snap.OSDs, CephOSDInfo{
					ID:          node.ID,
					Name:        node.Name,
					Host:        hostByChild[node.ID],
					DeviceClass: node.DeviceClass,
					Status:      strings.ToLower(node.Status),
					In:          node.Reweight > 0,
					Weight:      node.Reweight,
					CrushWeight: node.CrushWeight,
					TotalBytes:  node.KB * 1024,
					UsedBytes:   node.KBUsed * 1024,
					AvailBytes:  node.KBAvail * 1024,
					UsedPercent: node.Utilization,
					PGs:         node.PGs,
				})
			}
			sort.Slice(snap.OSDs, func(i, j int) bool {
				return snap.OSDs[i].ID < snap.OSDs[j].ID
			})
		}
	}

	detailsByID := make(map[int]cephPoolDetailRaw)
	detailsByName := make(map[string]cephPoolDetailRaw)
	if poolErr == nil {
		var details []cephPoolDetailRaw
		if json.Unmarshal(poolDetailBytes, &details) == nil {
			for _, d := range details {
				detailsByID[d.PoolID] = d
				detailsByName[d.PoolName] = d
			}
		}
	}

	seenPools := make(map[int]bool)
	for _, dp := range dfRaw.Pools {
		seenPools[dp.ID] = true
		d, hasDetail := detailsByID[dp.ID]
		if !hasDetail {
			d, hasDetail = detailsByName[dp.Name]
		}
		pct := dp.Stats.PercentUsed
		if pct <= 1.0 && (pct > 0 || dp.Stats.BytesUsed > 0) {
			pct *= 100.0
		}
		var apps []string
		poolType := ""
		if hasDetail {
			poolType = cephPoolTypeString(d.Type)
			for app := range d.ApplicationMetadata {
				apps = append(apps, app)
			}
			sort.Strings(apps)
		}
		snap.Pools = append(snap.Pools, CephPoolInfo{
			ID:            dp.ID,
			Name:          dp.Name,
			Type:          poolType,
			Size:          d.Size,
			MinSize:       d.MinSize,
			PGNum:         d.PGNum,
			PGPNum:        d.PGPNum,
			AutoscaleMode: d.AutoscaleMode,
			CrushRule:     d.CrushRule,
			Applications:  apps,
			StoredBytes:   dp.Stats.Stored,
			UsedBytes:     dp.Stats.BytesUsed,
			MaxAvailBytes: dp.Stats.MaxAvail,
			UsedPercent:   pct,
			Objects:       dp.Stats.Objects,
		})
	}
	for id, d := range detailsByID {
		if seenPools[id] {
			continue
		}
		var apps []string
		for app := range d.ApplicationMetadata {
			apps = append(apps, app)
		}
		sort.Strings(apps)
		snap.Pools = append(snap.Pools, CephPoolInfo{
			ID:            d.PoolID,
			Name:          d.PoolName,
			Type:          cephPoolTypeString(d.Type),
			Size:          d.Size,
			MinSize:       d.MinSize,
			PGNum:         d.PGNum,
			PGPNum:        d.PGPNum,
			AutoscaleMode: d.AutoscaleMode,
			CrushRule:     d.CrushRule,
			Applications:  apps,
		})
	}
	sort.Slice(snap.Pools, func(i, j int) bool {
		return snap.Pools[i].ID < snap.Pools[j].ID
	})

	if confBytes, err := c.readFileFn(confPath); err == nil {
		snap.Config = ParseCephConf(string(confBytes))
	}

	return snap
}

func cephPoolTypeString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.ToLower(t)
	case float64:
		switch int(t) {
		case 1:
			return "replicated"
		case 3:
			return "erasure"
		default:
			return strconv.Itoa(int(t))
		}
	case int:
		switch t {
		case 1:
			return "replicated"
		case 3:
			return "erasure"
		default:
			return strconv.Itoa(t)
		}
	default:
		return ""
	}
}

func ParseCephConf(content string) map[string]string {
	out := make(map[string]string)
	section := "global"
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments
		for _, marker := range []string{" #", " ;", "\t#", "\t;"} {
			if idx := strings.Index(line, marker); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			if sec != "" {
				section = sec
			}
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		if key == "" || isSensitiveCephConfKey(key) {
			continue
		}
		fullKey := section + "." + key
		out[fullKey] = val
	}
	return out
}

func isSensitiveCephConfKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, sub := range sensitiveCephConfSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}
