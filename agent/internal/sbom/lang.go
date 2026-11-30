package sbom

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"hostops-agent/internal/config"
)

const maxSBOMFileBytes = 16 * 1024 * 1024

func openRegularFileLimited(path string, maxBytes int64) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("skipping non-regular file %q", path)
	}
	if fi.Size() > maxBytes {
		_ = f.Close()
		return nil, fmt.Errorf("file %q exceeds max size %d", path, maxBytes)
	}
	return f, nil
}

func withLimitedFile(path string, fn func(io.Reader) error) error {
	f, err := openRegularFileLimited(path, maxSBOMFileBytes)
	if err != nil {
		return err
	}
	defer f.Close()
	return fn(io.LimitReader(f, maxSBOMFileBytes))
}

var skipDirNames = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	"__pycache__":  true,
	".cache":       true,
	"target":       true,
	".cargo":       true,
	"node_modules": true,
}

func CollectLanguagePackages(cfg *config.SBOMConfig) []Component {
	var out []Component
	roots := append([]string{}, cfg.ScanPaths...)
	// Also inspect system Python dist-packages if present
	for _, sysPy := range []string{"/usr/lib/python3/dist-packages", "/usr/local/lib"} {
		if _, err := os.Stat(sysPy); err == nil {
			roots = append(roots, sysPy)
		}
	}

	visitedRoots := make(map[string]bool)
	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		if visitedRoots[cleanRoot] {
			continue
		}
		visitedRoots[cleanRoot] = true
		if _, err := os.Stat(cleanRoot); err != nil {
			continue
		}
		rootDepth := strings.Count(cleanRoot, string(filepath.Separator))
		_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if skipDirNames[name] {
					return filepath.SkipDir
				}
				// Allow deeper scanning inside virtualenvs (site-packages / dist-packages)
				curDepth := strings.Count(path, string(filepath.Separator)) - rootDepth
				isSitePkgs := name == "site-packages" || name == "dist-packages"
				if curDepth > cfg.MaxDepth && !strings.Contains(path, "site-packages") && !strings.Contains(path, "dist-packages") && !isSitePkgs {
					return filepath.SkipDir
				}
				if strings.HasSuffix(name, ".dist-info") {
					metaPath := filepath.Join(path, "METADATA")
					installer := readSmallTextFile(filepath.Join(path, "INSTALLER"), 256)
					_ = withLimitedFile(metaPath, func(r io.Reader) error {
						if c, ok := parsePythonMetadataReaderWithInstaller(r, path, installer); ok {
							out = append(out, c)
						}
						return nil
					})
					return filepath.SkipDir
				}
				return nil
			}

			if !d.Type().IsRegular() {
				return nil
			}

			switch name {
			case "requirements.txt", "package-lock.json", "go.mod", "Cargo.lock":
				_ = withLimitedFile(path, func(r io.Reader) error {
					out = append(out, parseLanguageManifestReader(name, r, path)...)
					return nil
				})
			}
			return nil
		})
	}
	return out
}

func parseLanguageManifestReader(fileName string, r io.Reader, location string) []Component {
	switch fileName {
	case "requirements.txt":
		return parseRequirementsTxtReader(r, location)
	case "package-lock.json":
		return parsePackageLockJSONReader(r, location)
	case "go.mod":
		return parseGoModReader(r, location)
	case "Cargo.lock":
		return parseCargoLockReader(r, location)
	default:
		return nil
	}
}

var osPythonInstallers = map[string]bool{
	"debian":  true,
	"ubuntu":  true,
	"dpkg":    true,
	"apt":     true,
	"rpm":     true,
	"dnf":     true,
	"yum":     true,
	"apk":     true,
	"zypper":  true,
	"pacman":  true,
	"portage": true,
}

func readSmallTextFile(path string, maxBytes int64) string {
	f, err := openRegularFileLimited(path, maxBytes)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func isOSManagedPythonDist(location, installer string) bool {
	inst := strings.ToLower(strings.TrimSpace(installer))
	if inst != "" {
		return osPythonInstallers[inst]
	}
	norm := strings.ToLower(filepath.ToSlash(location))
	return strings.HasPrefix(norm, "/usr/lib/python") && strings.Contains(norm, "/dist-packages/")
}

func ParsePythonMetadata(content, location string) (Component, bool) {
	return parsePythonMetadataReaderWithInstaller(strings.NewReader(content), location, "")
}

func ParsePythonMetadataWithInstaller(content, location, installer string) (Component, bool) {
	return parsePythonMetadataReaderWithInstaller(strings.NewReader(content), location, installer)
}

func parsePythonMetadataReader(r io.Reader, location string) (Component, bool) {
	return parsePythonMetadataReaderWithInstaller(r, location, "")
}

func parsePythonMetadataReaderWithInstaller(r io.Reader, location, installer string) (Component, bool) {
	var name, version, lic string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break // End of RFC822 headers
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		switch k {
		case "Name":
			name = v
		case "Version":
			version = v
		case "License":
			if lic == "" && v != "UNKNOWN" {
				lic = v
			}
		case "License-Expression":
			if v != "" {
				lic = v
			}
		}
	}
	if name == "" || version == "" {
		return Component{}, false
	}
	normName := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	props := []Property{
		{Name: "hostops:pkg_type", Value: "pypi"},
		{Name: "hostops:ecosystem", Value: "PyPI"},
		{Name: "hostops:location", Value: location},
	}
	inst := strings.ToLower(strings.TrimSpace(installer))
	if inst != "" {
		props = append(props, Property{Name: "hostops:installer", Value: inst})
	}
	if isOSManagedPythonDist(location, inst) {
		props = append(props, Property{Name: "hostops:os_managed", Value: "true"})
	}
	c := Component{
		Type:       "library",
		Name:       name,
		Version:    version,
		PURL:       makePURL("pypi", "", normName, version, nil),
		Properties: props,
	}
	if lic != "" {
		c.Licenses = []LicenseChoice{{License: &LicenseObj{Name: lic}}}
	}
	return c, true
}

func ParseRequirementsTxt(content, location string) []Component {
	return parseRequirementsTxtReader(strings.NewReader(content), location)
}

func parseRequirementsTxtReader(r io.Reader, location string) []Component {
	var out []Component
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.IndexAny(line, ";#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "==") {
			parts := strings.SplitN(line, "==", 2)
			name := strings.TrimSpace(parts[0])
			if br := strings.IndexByte(name, '['); br >= 0 {
				name = name[:br]
			}
			ver := strings.TrimSpace(parts[1])
			if name != "" && ver != "" {
				normName := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
				out = append(out, Component{
					Type:    "library",
					Name:    name,
					Version: ver,
					PURL:    makePURL("pypi", "", normName, ver, nil),
					Properties: []Property{
						{Name: "hostops:pkg_type", Value: "pypi"},
						{Name: "hostops:ecosystem", Value: "PyPI"},
						{Name: "hostops:location", Value: location},
					},
				})
			}
		}
	}
	return out
}

func ParsePackageLockJSON(data []byte, location string) []Component {
	return parsePackageLockJSONReader(bytes.NewReader(data), location)
}

func parsePackageLockJSONReader(r io.Reader, location string) []Component {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			License string `json:"license"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil
	}
	var out []Component
	if len(doc.Packages) > 0 {
		for pkgPath, info := range doc.Packages {
			if pkgPath == "" || info.Version == "" {
				continue
			}
			name := info.Name
			if name == "" {
				const marker = "node_modules/"
				if idx := strings.LastIndex(pkgPath, marker); idx >= 0 {
					name = pkgPath[idx+len(marker):]
				}
			}
			if name == "" {
				continue
			}
			c := Component{
				Type:    "library",
				Name:    name,
				Version: info.Version,
				PURL:    "pkg:npm/" + name + "@" + info.Version,
				Properties: []Property{
					{Name: "hostops:pkg_type", Value: "npm"},
					{Name: "hostops:ecosystem", Value: "npm"},
					{Name: "hostops:location", Value: location},
				},
			}
			if info.License != "" {
				c.Licenses = []LicenseChoice{{License: &LicenseObj{ID: info.License}}}
			}
			out = append(out, c)
		}
		return out
	}
	for name, info := range doc.Dependencies {
		if name == "" || info.Version == "" {
			continue
		}
		out = append(out, Component{
			Type:    "library",
			Name:    name,
			Version: info.Version,
			PURL:    "pkg:npm/" + name + "@" + info.Version,
			Properties: []Property{
				{Name: "hostops:pkg_type", Value: "npm"},
				{Name: "hostops:ecosystem", Value: "npm"},
				{Name: "hostops:location", Value: location},
			},
		})
	}
	return out
}

func ParseGoMod(content, location string) []Component {
	return parseGoModReader(strings.NewReader(content), location)
}

func parseGoModReader(r io.Reader, location string) []Component {
	var out []Component
	inRequire := false
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			mod, ver := fields[0], fields[1]
			out = append(out, Component{
				Type:    "library",
				Name:    mod,
				Version: ver,
				PURL:    "pkg:golang/" + mod + "@" + ver,
				Properties: []Property{
					{Name: "hostops:pkg_type", Value: "golang"},
					{Name: "hostops:ecosystem", Value: "Go"},
					{Name: "hostops:location", Value: location},
				},
			})
		}
	}
	return out
}

func ParseCargoLock(content, location string) []Component {
	return parseCargoLockReader(strings.NewReader(content), location)
}

func parseCargoLockReader(r io.Reader, location string) []Component {
	var out []Component
	var curName, curVer string
	flush := func() {
		if curName != "" && curVer != "" {
			out = append(out, Component{
				Type:    "library",
				Name:    curName,
				Version: curVer,
				PURL:    makePURL("cargo", "", curName, curVer, nil),
				Properties: []Property{
					{Name: "hostops:pkg_type", Value: "cargo"},
					{Name: "hostops:ecosystem", Value: "crates.io"},
					{Name: "hostops:location", Value: location},
				},
			})
		}
		curName, curVer = "", ""
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "name = ") {
			curName = strings.Trim(strings.TrimPrefix(line, "name = "), `"`)
		} else if strings.HasPrefix(line, "version = ") {
			curVer = strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
		}
	}
	flush()
	return out
}
