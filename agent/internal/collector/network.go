package collector

import (
	"bufio"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type SocketInfo struct {
	Proto      string `json:"proto"`
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state"`
	PID        int    `json:"pid"`
	Process    string `json:"process"`
	User       string `json:"user"`
}

type NetworkSnapshot struct {
	Listening   []SocketInfo `json:"listening"`
	Connections []SocketInfo `json:"connections"`
}

type inodeOwner struct {
	pid     int
	process string
	user    string
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
}

func CollectNetwork() NetworkSnapshot {
	inodeMap := buildSocketInodeMap()
	snap := NetworkSnapshot{
		Listening:   []SocketInfo{},
		Connections: []SocketInfo{},
	}

	sources := []struct {
		proto string
		path  string
		isV6  bool
		isUDP bool
	}{
		{"tcp", "/proc/net/tcp", false, false},
		{"tcp6", "/proc/net/tcp6", true, false},
		{"udp", "/proc/net/udp", false, true},
		{"udp6", "/proc/net/udp6", true, true},
	}

	for _, src := range sources {
		f, err := os.Open(src.path)
		if err != nil {
			continue
		}
		entries := parseProcNetReader(f, src.proto, src.isV6, src.isUDP, inodeMap)
		_ = f.Close()
		for _, item := range entries {
			if item.State == "LISTEN" || (src.isUDP && item.RemotePort == 0) {
				snap.Listening = append(snap.Listening, item)
			} else {
				snap.Connections = append(snap.Connections, item)
			}
		}
	}

	sort.Slice(snap.Listening, func(i, j int) bool {
		if snap.Listening[i].LocalPort != snap.Listening[j].LocalPort {
			return snap.Listening[i].LocalPort < snap.Listening[j].LocalPort
		}
		return snap.Listening[i].Proto < snap.Listening[j].Proto
	})
	return snap
}

func ParseProcNet(content, proto string, isV6, isUDP bool, inodeMap map[string]inodeOwner) []SocketInfo {
	return parseProcNetReader(strings.NewReader(content), proto, isV6, isUDP, inodeMap)
}

func parseProcNetReader(r io.Reader, proto string, isV6, isUDP bool, inodeMap map[string]inodeOwner) []SocketInfo {
	var out []SocketInfo
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 32*1024), 1024*1024)
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			first = false
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		lip, lport, ok1 := decodeAddr(fields[1], isV6)
		rip, rport, ok2 := decodeAddr(fields[2], isV6)
		if !ok1 || !ok2 {
			continue
		}
		stHex := strings.ToUpper(fields[3])
		stName := tcpStates[stHex]
		if stName == "" {
			if isUDP && stHex == "07" {
				stName = "UNCONN"
			} else {
				stName = stHex
			}
		}
		inode := fields[9]
		owner := inodeMap[inode]
		out = append(out, SocketInfo{
			Proto:      proto,
			LocalIP:    lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			State:      stName,
			PID:        owner.pid,
			Process:    owner.process,
			User:       owner.user,
		})
	}
	return out
}

func decodeAddr(hexAddr string, isV6 bool) (string, int, bool) {
	parts := strings.SplitN(hexAddr, ":", 2)
	if len(parts) != 2 {
		return "", 0, false
	}
	port64, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, false
	}
	if !isV6 && len(raw) == 4 {
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), int(port64), true
	}
	if isV6 && len(raw) == 16 {
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			off := w * 4
			ip[off] = raw[off+3]
			ip[off+1] = raw[off+2]
			ip[off+2] = raw[off+1]
			ip[off+3] = raw[off]
		}
		return ip.String(), int(port64), true
	}
	return "", 0, false
}

func buildSocketInodeMap() map[string]inodeOwner {
	res := make(map[string]inodeOwner)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return res
	}
	uidCache := make(map[uint32]string)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := filepath.Join("/proc", e.Name())
		commBytes, err := os.ReadFile(filepath.Join(base, "comm"))
		if err != nil {
			continue
		}
		procName := strings.TrimSpace(string(commBytes))
		username := ""
		if fi, err := os.Stat(base); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				if u, ok := uidCache[st.Uid]; ok {
					username = u
				} else if usr, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil {
					uidCache[st.Uid] = usr.Username
					username = usr.Username
				}
			}
		}

		fdDir := filepath.Join(base, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
				res[inode] = inodeOwner{
					pid:     pid,
					process: procName,
					user:    username,
				}
			}
		}
	}
	return res
}
