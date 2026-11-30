package sbom

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	_ "modernc.org/sqlite"

	"hostops-agent/internal/config"
)

const (
	dockerSBOMTimeout              = 30 * time.Second
	dockerSBOMMaxCompsPerContainer = 10000
	maxRPMDBBytes                  = 64 * 1024 * 1024
	maxOSReleaseBytes              = 64 * 1024
)

// DockerTarget identifies a running container whose rootfs should be scanned for SBOM components.
type DockerTarget struct {
	ID         string
	ShortID    string
	Name       string
	Image      string
	PID        int
	Running    bool
	MergedDir  string
	WorkingDir string
}

// DockerTargetProvider enumerates running Docker containers up to maxContainers.
type DockerTargetProvider func(ctx context.Context, maxContainers int) []DockerTarget

var containerSkipTopDirs = map[string]bool{
	"proc": true,
	"sys":  true,
	"dev":  true,
	"run":  true,
	"tmp":  true,
}

// CollectDockerPackages scans running Docker containers' root filesystems for OS and language packages.
func CollectDockerPackages(ctx context.Context, cfg *config.SBOMConfig, targets []DockerTarget) []Component {
	if len(targets) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scanCtx, cancel := context.WithTimeout(ctx, dockerSBOMTimeout)
	defer cancel()

	var out []Component
	for _, t := range targets {
		if scanCtx.Err() != nil {
			break
		}
		if !t.Running {
			continue
		}
		out = append(out, collectSingleContainer(scanCtx, cfg, t)...)
	}
	return out
}

func collectSingleContainer(ctx context.Context, cfg *config.SBOMConfig, t DockerTarget) []Component {
	var root *os.Root
	var err error
	if t.PID > 0 {
		root, err = os.OpenRoot(fmt.Sprintf("/proc/%d/root", t.PID))
	}
	if root == nil && strings.TrimSpace(t.MergedDir) != "" {
		root, err = os.OpenRoot(t.MergedDir)
	}
	if err != nil || root == nil {
		return nil
	}
	defer root.Close()
	return collectContainerRoot(ctx, root, cfg, t)
}

// CollectContainerRoot scans an explicit root directory (primarily for tests) as a container rootfs.
func CollectContainerRoot(ctx context.Context, rootDir string, cfg *config.SBOMConfig, t DockerTarget) []Component {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil
	}
	defer root.Close()
	return collectContainerRoot(ctx, root, cfg, t)
}

func collectContainerRoot(ctx context.Context, root *os.Root, cfg *config.SBOMConfig, t DockerTarget) []Component {
	if ctx.Err() != nil {
		return nil
	}
	osInfo := readOSReleaseFromRoot(root)

	var comps []Component
	comps = append(comps, collectContainerOSPackages(root, osInfo)...)
	if len(comps) < dockerSBOMMaxCompsPerContainer && ctx.Err() == nil {
		comps = append(comps, collectContainerLanguagePackages(ctx, root, cfg, t)...)
	}
	if len(comps) > dockerSBOMMaxCompsPerContainer {
		comps = comps[:dockerSBOMMaxCompsPerContainer]
	}
	return attachContainerProperties(comps, t)
}

func readOSReleaseFromRoot(root *os.Root) OSRelease {
	for _, candidate := range []string{"etc/os-release", "usr/lib/os-release"} {
		f, err := openInRootLimited(root, candidate, maxOSReleaseBytes, false)
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxOSReleaseBytes))
		_ = f.Close()
		if readErr == nil && len(data) > 0 {
			return parseOSRelease(data)
		}
	}
	return OSRelease{ID: "linux", Name: "Linux", PrettyName: "Linux"}
}

func collectContainerOSPackages(root *os.Root, osInfo OSRelease) []Component {
	var comps []Component

	// Debian / Ubuntu main dpkg status
	if f, err := openInRootLimited(root, "var/lib/dpkg/status", maxSBOMFileBytes, false); err == nil {
		comps = append(comps, parseDpkgStatusReaderWithOS(io.LimitReader(f, maxSBOMFileBytes), osInfo, "/var/lib/dpkg/status")...)
		_ = f.Close()
	}

	// Google Distroless / sliced dpkg status.d/*
	if entries, err := fs.ReadDir(root.FS(), "var/lib/dpkg/status.d"); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || strings.HasSuffix(entry.Name(), ".md5sums") {
				continue
			}
			relPath := path.Join("var/lib/dpkg/status.d", entry.Name())
			if f, openErr := openInRootLimited(root, relPath, maxSBOMFileBytes, true); openErr == nil {
				comps = append(comps, parseDpkgStatusReaderWithOS(io.LimitReader(f, maxSBOMFileBytes), osInfo, "/"+relPath)...)
				_ = f.Close()
			}
		}
	}

	// Alpine apk DB
	for _, apkRel := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if f, err := openInRootLimited(root, apkRel, maxSBOMFileBytes, false); err == nil {
			comps = append(comps, parseApkInstalledReaderWithOS(io.LimitReader(f, maxSBOMFileBytes), osInfo, "/"+apkRel)...)
			_ = f.Close()
			break
		}
	}

	// RPM DB (SQLite / NDB / BDB via Pure-Go go-rpmdb)
	rpmCandidates := []string{
		"var/lib/rpm/rpmdb.sqlite",
		"usr/lib/sysimage/rpm/rpmdb.sqlite",
		"var/lib/rpm/Packages.db",
		"usr/lib/sysimage/rpm/Packages.db",
		"var/lib/rpm/Packages",
		"usr/lib/sysimage/rpm/Packages",
	}
	for _, rpmRel := range rpmCandidates {
		if pkgs, ok := parseRPMDBFromRoot(root, rpmRel, osInfo); ok {
			comps = append(comps, pkgs...)
			break
		}
	}

	return comps
}

func parseRPMDBFromRoot(root *os.Root, relPath string, osInfo OSRelease) ([]Component, bool) {
	f, err := openInRootLimited(root, relPath, maxRPMDBBytes, false)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	// Copy to a temporary file so SQLite/BDB never writes -wal/-shm into container rootfs.
	tmpFile, err := os.CreateTemp("", "hostops-rpmdb-*")
	if err != nil {
		return nil, false
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if _, err := io.Copy(tmpFile, io.LimitReader(f, maxRPMDBBytes)); err != nil {
		_ = tmpFile.Close()
		return nil, false
	}
	if err := tmpFile.Close(); err != nil {
		return nil, false
	}

	db, err := rpmdb.Open(tmpPath)
	if err != nil {
		log.Printf("container sbom: failed to open rpm db %s: %v", relPath, err)
		return nil, false
	}
	defer func() {
		_ = db.Close()
	}()

	pkgs, err := db.ListPackages()
	if err != nil {
		log.Printf("container sbom: failed to list rpm packages from %s: %v", relPath, err)
		return nil, false
	}

	distroID := strings.ToLower(strings.TrimSpace(osInfo.ID))
	if distroID == "" || distroID == "linux" {
		distroID = "rhel"
	}
	distroVer := normalizeDistroVersion(distroID, osInfo.VersionID)
	ecosystem := rpmEcosystemName(distroID)
	location := "/" + strings.TrimPrefix(relPath, "/")
	out := make([]Component, 0, len(pkgs))
	for _, p := range pkgs {
		if p == nil || p.Name == "" {
			continue
		}
		ver := p.Version
		if p.Release != "" {
			ver = p.Version + "-" + p.Release
		}
		if p.Epoch != nil && *p.Epoch > 0 {
			ver = fmt.Sprintf("%d:%s", *p.Epoch, ver)
		}
		srcName := parseSourceRPMName(p.SourceRpm)
		if srcName == "" {
			srcName = p.Name
		}
		quals := map[string]string{"arch": p.Arch}
		if distroVer != "" {
			quals["distro"] = distroID + "-" + distroVer
		}
		props := []Property{
			{Name: "hostops:pkg_type", Value: "rpm"},
			{Name: "hostops:ecosystem", Value: ecosystem},
			{Name: "hostops:location", Value: location},
			{Name: "hostops:source_pkg", Value: srcName},
			{Name: "hostops:source_version", Value: ver},
			{Name: "hostops:distro_id", Value: distroID},
		}
		if distroVer != "" {
			props = append(props, Property{Name: "hostops:distro_version", Value: distroVer})
		}
		c := Component{
			Type:       "library",
			Name:       p.Name,
			Version:    ver,
			PURL:       makePURL("rpm", distroID, p.Name, ver, quals),
			Properties: props,
		}
		if p.License != "" && p.License != "(none)" {
			c.Licenses = []LicenseChoice{{License: &LicenseObj{ID: p.License}}}
		}
		out = append(out, c)
	}
	return out, true
}

func collectContainerLanguagePackages(ctx context.Context, root *os.Root, cfg *config.SBOMConfig, t DockerTarget) []Component {
	maxDepth := 5
	var scanPaths []string
	if cfg != nil {
		if cfg.MaxDepth > 0 {
			maxDepth = cfg.MaxDepth
		}
		scanPaths = append(scanPaths, cfg.DockerScanPaths...)
	} else {
		scanPaths = []string{"/app", "/srv", "/opt", "/var/www", "/usr/src/app"}
	}
	if wd := strings.TrimSpace(t.WorkingDir); wd != "" && filepath.Clean(wd) != "/" {
		scanPaths = append(scanPaths, wd)
	}
	scanPaths = append(scanPaths, "/usr/lib/python3/dist-packages", "/usr/local/lib")

	var out []Component
	visitedRoots := make(map[string]bool)
	rootFS := root.FS()

	for _, rawRoot := range scanPaths {
		if ctx.Err() != nil || len(out) >= dockerSBOMMaxCompsPerContainer {
			break
		}
		cleaned := path.Clean("/" + strings.TrimSpace(rawRoot))
		if cleaned == "/" || cleaned == "." {
			continue
		}
		relRoot := strings.TrimPrefix(cleaned, "/")
		firstSeg := strings.SplitN(relRoot, "/", 2)[0]
		if containerSkipTopDirs[firstSeg] {
			continue
		}
		if visitedRoots[relRoot] {
			continue
		}
		visitedRoots[relRoot] = true

		if _, err := fs.Stat(rootFS, relRoot); err != nil {
			continue
		}
		rootDepth := strings.Count(relRoot, "/")

		_ = fs.WalkDir(rootFS, relRoot, func(relPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if ctx.Err() != nil || len(out) >= dockerSBOMMaxCompsPerContainer {
				return fs.SkipAll
			}
			name := d.Name()
			if d.IsDir() {
				if skipDirNames[name] || (relPath == name && containerSkipTopDirs[name]) {
					return filepath.SkipDir
				}
				curDepth := strings.Count(relPath, "/") - rootDepth
				isSitePkgs := name == "site-packages" || name == "dist-packages"
				if curDepth > maxDepth && !strings.Contains(relPath, "site-packages") && !strings.Contains(relPath, "dist-packages") && !isSitePkgs {
					return filepath.SkipDir
				}
				if strings.HasSuffix(name, ".dist-info") {
					metaRel := path.Join(relPath, "METADATA")
					installer := ""
					if inf, ierr := openInRootLimited(root, path.Join(relPath, "INSTALLER"), 256, true); ierr == nil {
						if data, rerr := io.ReadAll(io.LimitReader(inf, 256)); rerr == nil {
							installer = strings.TrimSpace(string(data))
						}
						_ = inf.Close()
					}
					if f, err := openInRootLimited(root, metaRel, maxSBOMFileBytes, true); err == nil {
						if c, ok := parsePythonMetadataReaderWithInstaller(io.LimitReader(f, maxSBOMFileBytes), "/"+relPath, installer); ok {
							out = append(out, c)
						}
						_ = f.Close()
					}
					return filepath.SkipDir
				}
				return nil
			}

			if !d.Type().IsRegular() {
				return nil
			}

			switch name {
			case "requirements.txt", "package-lock.json", "go.mod", "Cargo.lock":
				if f, err := openInRootLimited(root, relPath, maxSBOMFileBytes, true); err == nil {
					out = append(out, parseLanguageManifestReader(name, io.LimitReader(f, maxSBOMFileBytes), "/"+relPath)...)
					_ = f.Close()
				}
			}
			return nil
		})
	}
	return out
}

func openInRootLimited(root *os.Root, relPath string, maxBytes int64, rejectSymlink bool) (*os.File, error) {
	rel := strings.TrimPrefix(path.Clean("/"+relPath), "/")
	if rel == "" || rel == "." {
		return nil, fmt.Errorf("invalid relative path %q", relPath)
	}
	if rejectSymlink {
		lfi, err := root.Lstat(rel)
		if err != nil {
			return nil, err
		}
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return nil, fmt.Errorf("skipping non-regular or symlinked file %q", rel)
		}
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("skipping non-regular file %q", rel)
	}
	if fi.Size() > maxBytes {
		_ = f.Close()
		return nil, fmt.Errorf("file %q exceeds max size %d", rel, maxBytes)
	}
	return f, nil
}

func attachContainerProperties(comps []Component, t DockerTarget) []Component {
	if len(comps) == 0 {
		return nil
	}
	cid := t.ShortID
	if cid == "" && len(t.ID) > 0 {
		cid = t.ID
		if len(cid) > 12 {
			cid = cid[:12]
		}
	}
	for i := range comps {
		comps[i].Properties = append(comps[i].Properties,
			Property{Name: "hostops:scope", Value: "container"},
			Property{Name: "hostops:container_id", Value: cid},
			Property{Name: "hostops:container_name", Value: t.Name},
			Property{Name: "hostops:container_image", Value: t.Image},
		)
	}
	return comps
}
