package sbom

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"hostops-agent/internal/config"
	"hostops-agent/internal/shm"
)

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type LicenseChoice struct {
	License *LicenseObj `json:"license,omitempty"`
}

type LicenseObj struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type Component struct {
	Type       string          `json:"type"`
	BOMRef     string          `json:"bom-ref,omitempty"`
	Name       string          `json:"name"`
	Version    string          `json:"version,omitempty"`
	PURL       string          `json:"purl,omitempty"`
	Licenses   []LicenseChoice `json:"licenses,omitempty"`
	Properties []Property      `json:"properties,omitempty"`
}

type Metadata struct {
	Timestamp string         `json:"timestamp"`
	Tools     []ToolInfo     `json:"tools,omitempty"`
	Component *RootComponent `json:"component,omitempty"`
}

type ToolInfo struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type RootComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type CycloneDXBOM struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
}

const (
	minSBOMRefreshInterval = 5 * time.Second
	sbomCacheFileName      = "sbom-cache.json"
)

type Manager struct {
	mu             sync.Mutex
	store          *shm.Store
	cachePath      string
	lastScan       time.Time
	dockerProvider DockerTargetProvider
}

func NewManager() *Manager {
	return &Manager{}
}

func NewManagerWithStore(store *shm.Store) *Manager {
	return &Manager{store: store}
}

func (m *Manager) SetDockerTargetProvider(provider DockerTargetProvider) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dockerProvider = provider
}

func (m *Manager) ensureCacheLocked(ctx context.Context, cfg *config.SBOMConfig, agentVersion string, refresh bool) (string, error) {
	if m.cachePath != "" {
		if _, err := os.Stat(m.cachePath); err == nil {
			if !refresh || time.Since(m.lastScan) < minSBOMRefreshInterval {
				return m.cachePath, nil
			}
		}
	}
	if m.store == nil {
		store, err := shm.NewStore("", 0)
		if err != nil {
			return "", err
		}
		m.store = store
	}
	targets := m.resolveDockerTargetsLocked(ctx, cfg)
	bom := CollectAllWithDocker(ctx, cfg, agentVersion, targets)
	path, err := m.store.WriteFileAtomic(sbomCacheFileName, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(bom)
	})
	bom = nil
	debug.FreeOSMemory()
	if err != nil {
		return "", err
	}
	m.cachePath = path
	m.lastScan = time.Now()
	return path, nil
}

func (m *Manager) resolveDockerTargetsLocked(ctx context.Context, cfg *config.SBOMConfig) []DockerTarget {
	if m.dockerProvider == nil {
		return nil
	}
	if cfg != nil && !cfg.EffectiveIncludeDocker() {
		return nil
	}
	maxContainers := config.DefaultSBOMDockerMaxContainers
	if cfg != nil && cfg.DockerMaxContainers > 0 {
		maxContainers = cfg.DockerMaxContainers
	}
	return m.dockerProvider(ctx, maxContainers)
}

// WriteJSON streams the CycloneDX SBOM JSON from /dev/shm cache so the agent does not retain SBOM trees on the Go heap.
func (m *Manager) WriteJSON(w io.Writer, cfg *config.SBOMConfig, agentVersion string, refresh bool) error {
	return m.WriteJSONContext(context.Background(), w, cfg, agentVersion, refresh)
}

// WriteJSONContext streams the CycloneDX SBOM JSON using ctx for container rootfs discovery.
func (m *Manager) WriteJSONContext(ctx context.Context, w io.Writer, cfg *config.SBOMConfig, agentVersion string, refresh bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	path, err := m.ensureCacheLocked(ctx, cfg, agentVersion, refresh)
	var f *os.File
	if err == nil {
		var openErr error
		f, openErr = os.Open(path)
		if openErr != nil {
			err = openErr
		}
	}
	var fallbackTargets []DockerTarget
	if err != nil || f == nil {
		fallbackTargets = m.resolveDockerTargetsLocked(ctx, cfg)
	}
	m.mu.Unlock()

	if err == nil && f != nil {
		defer f.Close()
		buf := make([]byte, 32*1024)
		_, cpErr := io.CopyBuffer(w, f, buf)
		return cpErr
	}

	// Fallback if /dev/shm cache could not be written or opened.
	bom := CollectAllWithDocker(ctx, cfg, agentVersion, fallbackTargets)
	encErr := json.NewEncoder(w).Encode(bom)
	bom = nil
	debug.FreeOSMemory()
	return encErr
}

func (m *Manager) Get(cfg *config.SBOMConfig, agentVersion string, refresh bool) *CycloneDXBOM {
	return m.GetContext(context.Background(), cfg, agentVersion, refresh)
}

func (m *Manager) GetContext(ctx context.Context, cfg *config.SBOMConfig, agentVersion string, refresh bool) *CycloneDXBOM {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	path, err := m.ensureCacheLocked(ctx, cfg, agentVersion, refresh)
	var f *os.File
	if err == nil {
		var openErr error
		f, openErr = os.Open(path)
		if openErr != nil {
			err = openErr
		}
	}
	var fallbackTargets []DockerTarget
	if err != nil || f == nil {
		fallbackTargets = m.resolveDockerTargetsLocked(ctx, cfg)
	}
	m.mu.Unlock()

	if err == nil && f != nil {
		defer f.Close()
		var bom CycloneDXBOM
		if decErr := json.NewDecoder(f).Decode(&bom); decErr == nil {
			return &bom
		}
	}
	return CollectAllWithDocker(ctx, cfg, agentVersion, fallbackTargets)
}

func newUUIDURN() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func CollectAll(cfg *config.SBOMConfig, agentVersion string) *CycloneDXBOM {
	return CollectAllWithDocker(context.Background(), cfg, agentVersion, nil)
}

func CollectAllWithDocker(ctx context.Context, cfg *config.SBOMConfig, agentVersion string, dockerTargets []DockerTarget) *CycloneDXBOM {
	hostname, _ := os.Hostname()
	osInfo := ReadOSRelease()

	var all []Component
	if cfg == nil {
		cfg = &config.SBOMConfig{MaxDepth: 5}
	}
	hostComps := append([]Component(nil), CollectOSPackages(osInfo)...)
	hostComps = append(hostComps, CollectLanguagePackages(cfg)...)
	for i := range hostComps {
		hasScope := false
		for _, p := range hostComps[i].Properties {
			if p.Name == "hostops:scope" {
				hasScope = true
				break
			}
		}
		if !hasScope {
			hostComps[i].Properties = append(hostComps[i].Properties, Property{Name: "hostops:scope", Value: "host"})
		}
	}
	all = append(all, hostComps...)

	if cfg.EffectiveIncludeDocker() && len(dockerTargets) > 0 {
		all = append(all, CollectDockerPackages(ctx, cfg, dockerTargets)...)
	}

	// Deduplicate by (container_id, purl, name, version, location)
	seen := make(map[string]struct{}, len(all))
	deduped := make([]Component, 0, len(all))
	for _, c := range all {
		var loc, cid string
		for _, p := range c.Properties {
			switch p.Name {
			case "hostops:location":
				loc = p.Value
			case "hostops:container_id":
				cid = p.Value
			}
		}
		key := cid + "|" + c.PURL + "|" + c.Name + "|" + c.Version + "|" + loc
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		c.BOMRef = fmt.Sprintf("comp-%d", len(deduped)+1)
		deduped = append(deduped, c)
	}

	return &CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: newUUIDURN(),
		Version:      1,
		Metadata: Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []ToolInfo{
				{Vendor: "HostOps", Name: "hostops-agent", Version: agentVersion},
			},
			Component: &RootComponent{
				Type:    "operating-system",
				Name:    hostname,
				Version: osInfo.PrettyName,
			},
		},
		Components: deduped,
	}
}

func makePURL(pkgType, namespace, name, version string, qualifiers map[string]string) string {
	escName := url.PathEscape(name)
	var base string
	if namespace != "" {
		base = fmt.Sprintf("pkg:%s/%s/%s", pkgType, url.PathEscape(namespace), escName)
	} else {
		base = fmt.Sprintf("pkg:%s/%s", pkgType, escName)
	}
	if version != "" {
		base += "@" + url.PathEscape(version)
	}
	if len(qualifiers) > 0 {
		q := url.Values{}
		for k, v := range qualifiers {
			if v != "" {
				q.Set(k, v)
			}
		}
		if enc := q.Encode(); enc != "" {
			base += "?" + enc
		}
	}
	return base
}
