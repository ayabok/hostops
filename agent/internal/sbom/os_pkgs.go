package sbom

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type OSRelease struct {
	ID              string
	VersionID       string
	VersionCodename string
	Name            string
	PrettyName      string
}

func ReadOSRelease() OSRelease {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return OSRelease{ID: "linux", Name: "Linux", PrettyName: "Linux"}
	}
	return parseOSRelease(data)
}

func parseOSRelease(data []byte) OSRelease {
	out := OSRelease{ID: "linux", Name: "Linux"}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		switch k {
		case "ID":
			out.ID = strings.ToLower(v)
		case "VERSION_ID":
			out.VersionID = v
		case "VERSION_CODENAME":
			out.VersionCodename = strings.ToLower(v)
		case "NAME":
			out.Name = v
		case "PRETTY_NAME":
			out.PrettyName = v
		}
	}
	if out.PrettyName == "" {
		out.PrettyName = strings.TrimSpace(out.Name + " " + out.VersionID)
	}
	return out
}

func normalizeDistroVersion(distroID, versionID string) string {
	ver := strings.TrimSpace(versionID)
	if ver == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(distroID)) {
	case "alpine":
		parts := strings.Split(ver, ".")
		if len(parts) >= 2 {
			return parts[0] + "." + parts[1]
		}
		return ver
	case "debian", "rhel", "redhat", "rocky", "almalinux", "alma", "centos", "ol", "oracle":
		if idx := strings.IndexByte(ver, '.'); idx > 0 {
			return ver[:idx]
		}
		return ver
	default:
		return ver
	}
}

func rpmEcosystemName(distroID string) string {
	switch strings.ToLower(strings.TrimSpace(distroID)) {
	case "rocky":
		return "Rocky Linux"
	case "almalinux", "alma":
		return "AlmaLinux"
	case "centos":
		return "CentOS"
	case "fedora":
		return "Fedora"
	case "ol", "oracle":
		return "Oracle Linux"
	case "opensuse", "opensuse-leap", "opensuse-tumbleweed":
		return "openSUSE"
	case "sles":
		return "SUSE"
	default:
		return "RedHat"
	}
}

func parseDpkgSource(raw, pkgName, pkgVer string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return pkgName, pkgVer
	}
	if openIdx := strings.IndexByte(s, '('); openIdx >= 0 {
		srcName := strings.TrimSpace(s[:openIdx])
		rest := s[openIdx+1:]
		srcVer := pkgVer
		if closeIdx := strings.IndexByte(rest, ')'); closeIdx >= 0 {
			if v := strings.TrimSpace(rest[:closeIdx]); v != "" {
				srcVer = v
			}
		}
		if srcName == "" {
			srcName = pkgName
		}
		return srcName, srcVer
	}
	return s, pkgVer
}

func parseSourceRPMName(srpm string) string {
	s := strings.TrimSpace(srpm)
	if s == "" || s == "(none)" {
		return ""
	}
	s = strings.TrimSuffix(s, ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	// Format: <name>-<version>-<release>
	lastDash := strings.LastIndexByte(s, '-')
	if lastDash <= 0 {
		return ""
	}
	s = s[:lastDash]
	prevDash := strings.LastIndexByte(s, '-')
	if prevDash <= 0 {
		return ""
	}
	return s[:prevDash]
}

func formatRPMVersion(epoch, verRel string) string {
	ep := strings.TrimSpace(epoch)
	if ep == "" || ep == "(none)" || ep == "0" {
		return verRel
	}
	if n, err := strconv.Atoi(ep); err == nil && n > 0 {
		return fmt.Sprintf("%d:%s", n, verRel)
	}
	return verRel
}

func CollectOSPackages(osInfo OSRelease) []Component {
	var comps []Component
	if f, err := os.Open("/var/lib/dpkg/status"); err == nil {
		comps = append(comps, parseDpkgStatusReaderWithOS(f, osInfo, "/var/lib/dpkg/status")...)
		_ = f.Close()
	}
	if f, err := os.Open("/lib/apk/db/installed"); err == nil {
		comps = append(comps, parseApkInstalledReaderWithOS(f, osInfo, "/lib/apk/db/installed")...)
		_ = f.Close()
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		if len(comps) == 0 {
			comps = append(comps, collectRPM(osInfo)...)
		}
	}
	return comps
}

func ParseDpkgStatus(content, distroID string) []Component {
	return parseDpkgStatusReaderWithOS(strings.NewReader(content), OSRelease{ID: distroID}, "/var/lib/dpkg/status")
}

func ParseDpkgStatusWithOS(content string, osInfo OSRelease) []Component {
	return parseDpkgStatusReaderWithOS(strings.NewReader(content), osInfo, "/var/lib/dpkg/status")
}

func parseDpkgStatusReader(r io.Reader, distroID string) []Component {
	return parseDpkgStatusReaderWithOS(r, OSRelease{ID: distroID}, "/var/lib/dpkg/status")
}

func parseDpkgStatusReaderWithLocation(r io.Reader, distroID, location string) []Component {
	return parseDpkgStatusReaderWithOS(r, OSRelease{ID: distroID}, location)
}

func parseDpkgStatusReaderWithOS(r io.Reader, osInfo OSRelease, location string) []Component {
	distroID := strings.ToLower(strings.TrimSpace(osInfo.ID))
	if distroID == "" || distroID == "linux" {
		distroID = "debian"
	}
	distroVer := normalizeDistroVersion(distroID, osInfo.VersionID)
	if location == "" {
		location = "/var/lib/dpkg/status"
	}
	var out []Component
	var pkg, ver, arch, status, sourceRaw string
	flush := func() {
		if pkg != "" && strings.Contains(status, "installed") {
			srcName, srcVer := parseDpkgSource(sourceRaw, pkg, ver)
			quals := map[string]string{"arch": arch}
			if distroVer != "" {
				quals["distro"] = distroID + "-" + distroVer
			}
			purl := makePURL("deb", distroID, pkg, ver, quals)
			props := []Property{
				{Name: "hostops:pkg_type", Value: "deb"},
				{Name: "hostops:ecosystem", Value: capitalize(distroID)},
				{Name: "hostops:location", Value: location},
				{Name: "hostops:source_pkg", Value: srcName},
				{Name: "hostops:source_version", Value: srcVer},
				{Name: "hostops:distro_id", Value: distroID},
			}
			if distroVer != "" {
				props = append(props, Property{Name: "hostops:distro_version", Value: distroVer})
			}
			out = append(out, Component{
				Type:       "library",
				Name:       pkg,
				Version:    ver,
				PURL:       purl,
				Properties: props,
			})
		}
		pkg, ver, arch, status, sourceRaw = "", "", "", "", ""
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		k := line[:idx]
		v := strings.TrimSpace(line[idx+1:])
		switch k {
		case "Package":
			pkg = v
		case "Version":
			ver = v
		case "Architecture":
			arch = v
		case "Status":
			status = v
		case "Source":
			sourceRaw = v
		}
	}
	flush()
	return out
}

func ParseApkInstalled(content string) []Component {
	return parseApkInstalledReaderWithOS(strings.NewReader(content), OSRelease{ID: "alpine"}, "/lib/apk/db/installed")
}

func ParseApkInstalledWithOS(content string, osInfo OSRelease) []Component {
	return parseApkInstalledReaderWithOS(strings.NewReader(content), osInfo, "/lib/apk/db/installed")
}

func parseApkInstalledReader(r io.Reader) []Component {
	return parseApkInstalledReaderWithOS(r, OSRelease{ID: "alpine"}, "/lib/apk/db/installed")
}

func parseApkInstalledReaderWithLocation(r io.Reader, location string) []Component {
	return parseApkInstalledReaderWithOS(r, OSRelease{ID: "alpine"}, location)
}

func parseApkInstalledReaderWithOS(r io.Reader, osInfo OSRelease, location string) []Component {
	if location == "" {
		location = "/lib/apk/db/installed"
	}
	distroVer := normalizeDistroVersion("alpine", osInfo.VersionID)
	var out []Component
	var pkg, ver, arch, lic, origin string
	flush := func() {
		if pkg != "" {
			srcName := origin
			if srcName == "" {
				srcName = pkg
			}
			quals := map[string]string{"arch": arch}
			if distroVer != "" {
				quals["distro"] = "alpine-" + distroVer
			}
			props := []Property{
				{Name: "hostops:pkg_type", Value: "apk"},
				{Name: "hostops:ecosystem", Value: "Alpine"},
				{Name: "hostops:location", Value: location},
				{Name: "hostops:source_pkg", Value: srcName},
				{Name: "hostops:source_version", Value: ver},
				{Name: "hostops:distro_id", Value: "alpine"},
			}
			if distroVer != "" {
				props = append(props, Property{Name: "hostops:distro_version", Value: distroVer})
			}
			c := Component{
				Type:       "library",
				Name:       pkg,
				Version:    ver,
				PURL:       makePURL("apk", "alpine", pkg, ver, quals),
				Properties: props,
			}
			if lic != "" {
				c.Licenses = []LicenseChoice{{License: &LicenseObj{ID: lic}}}
			}
			out = append(out, c)
		}
		pkg, ver, arch, lic, origin = "", "", "", "", ""
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		val := line[2:]
		switch line[0] {
		case 'P':
			pkg = val
		case 'V':
			ver = val
		case 'A':
			arch = val
		case 'L':
			lic = val
		case 'o':
			origin = val
		}
	}
	flush()
	return out
}

func collectRPM(osInfo OSRelease) []Component {
	cmd := exec.Command("rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{LICENSE}\t%{SOURCERPM}\n")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	if err := cmd.Start(); err != nil {
		return nil
	}
	distroID := strings.ToLower(strings.TrimSpace(osInfo.ID))
	if distroID == "" || distroID == "linux" {
		distroID = "rhel"
	}
	distroVer := normalizeDistroVersion(distroID, osInfo.VersionID)
	ecosystem := rpmEcosystemName(distroID)

	var out []Component
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Split(line, "\t")
		if len(parts) < 4 || parts[0] == "" {
			continue
		}
		name, epoch, verRel, arch := parts[0], parts[1], parts[2], parts[3]
		ver := formatRPMVersion(epoch, verRel)
		lic := ""
		if len(parts) > 4 && parts[4] != "(none)" {
			lic = parts[4]
		}
		srpm := ""
		if len(parts) > 5 {
			srpm = parts[5]
		}
		srcName := parseSourceRPMName(srpm)
		if srcName == "" {
			srcName = name
		}
		quals := map[string]string{"arch": arch}
		if distroVer != "" {
			quals["distro"] = distroID + "-" + distroVer
		}
		props := []Property{
			{Name: "hostops:pkg_type", Value: "rpm"},
			{Name: "hostops:ecosystem", Value: ecosystem},
			{Name: "hostops:location", Value: "rpmdb"},
			{Name: "hostops:source_pkg", Value: srcName},
			{Name: "hostops:source_version", Value: ver},
			{Name: "hostops:distro_id", Value: distroID},
		}
		if distroVer != "" {
			props = append(props, Property{Name: "hostops:distro_version", Value: distroVer})
		}
		c := Component{
			Type:       "library",
			Name:       name,
			Version:    ver,
			PURL:       makePURL("rpm", distroID, name, ver, quals),
			Properties: props,
		}
		if lic != "" {
			c.Licenses = []LicenseChoice{{License: &LicenseObj{ID: lic}}}
		}
		out = append(out, c)
	}
	if err := cmd.Wait(); err != nil {
		return nil
	}
	return out
}

func capitalize(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
