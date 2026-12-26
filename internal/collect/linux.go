package collect

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type inodeOwner struct {
	pid  int
	comm string
	exe  string
}

func collectLinuxFull() ([]Connection, []Listener, error) {
	inodes := scanProcSocketInodes()
	var conns []Connection
	var listeners []Listener
	sources := []struct {
		path  string
		proto string
		v6    bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp6", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp6", true},
	}

	for _, src := range sources {
		raw, err := os.ReadFile(src.path)
		if err != nil {
			continue
		}
		parsed, lst := parseProcNetTableFull(raw, src.proto, src.v6, inodes)
		conns = append(conns, parsed...)
		listeners = append(listeners, lst...)
	}
	return conns, listeners, nil
}

// ParseProcNetTable parses Linux /proc/net/{tcp,tcp6,udp,udp6} tables.
func ParseProcNetTable(raw []byte, proto string, v6 bool, inodes map[string]inodeOwner) []Connection {
	conns, _ := parseProcNetTableFull(raw, proto, v6, inodes)
	return conns
}

func parseProcNetTableFull(raw []byte, proto string, v6 bool, inodes map[string]inodeOwner) ([]Connection, []Listener) {
	var conns []Connection
	var listeners []Listener
	sc := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		stateHex := fields[3]
		localIP, localPort, okL := parseProcAddr(fields[1], v6)
		if stateHex == "0A" { // TCP_LISTEN
			if okL && localPort > 0 {
				owner := inodes[fields[9]]
				listeners = append(listeners, Listener{
					PID:        owner.pid,
					Process:    owner.comm,
					Proto:      proto,
					Addr:       localIP,
					Port:       localPort,
					ExposedLAN: isExposedBind(localIP),
				})
			}
			continue
		}
		remIP, remPort, okR := parseProcAddr(fields[2], v6)
		if !okL || !okR || remPort == 0 || remIP == "0.0.0.0" || remIP == "::" {
			continue
		}
		inode := fields[9]
		owner := inodes[inode]
		conns = append(conns, Connection{
			PID:        owner.pid,
			Process:    owner.comm,
			BinaryPath: owner.exe,
			Proto:      proto,
			LocalAddr:  localIP,
			RemoteIP:   remIP,
			RemotePort: remPort,
			State:      tcpStateName(stateHex),
		})
	}
	return conns, listeners
}

func parseProcAddr(hexPair string, v6 bool) (string, int, bool) {
	ipHex, portHex, ok := strings.Cut(hexPair, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil {
		return "", 0, false
	}
	b, err := hex.DecodeString(ipHex)
	if err != nil {
		return "", 0, false
	}
	if !v6 && len(b) == 4 {
		// /proc/net/tcp stores IPv4 in little-endian order on x86/arm64.
		ip := net.IPv4(b[3], b[2], b[1], b[0])
		return ip.String(), int(port), true
	}
	if v6 && len(b) == 16 {
		// Each 32-bit word is stored in little-endian byte order.
		var out [16]byte
		for w := 0; w < 4; w++ {
			out[w*4+0] = b[w*4+3]
			out[w*4+1] = b[w*4+2]
			out[w*4+2] = b[w*4+1]
			out[w*4+3] = b[w*4+0]
		}
		return net.IP(out[:]).String(), int(port), true
	}
	return "", 0, false
}

func tcpStateName(hexState string) string {
	switch hexState {
	case "01":
		return "ESTABLISHED"
	case "02":
		return "SYN_SENT"
	case "03":
		return "SYN_RECV"
	case "06":
		return "TIME_WAIT"
	case "07":
		return "CLOSE"
	case "08":
		return "CLOSE_WAIT"
	case "0A":
		return "LISTEN"
	default:
		return hexState
	}
}

func scanProcSocketInodes() map[string]inodeOwner {
	owners := make(map[string]inodeOwner)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var comm, exe string
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := target[len("socket:[") : len(target)-1]
			if comm == "" {
				if raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); err == nil {
					comm = strings.TrimSpace(string(raw))
				}
				exe, _ = os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
			}
			owners[inode] = inodeOwner{pid: pid, comm: comm, exe: exe}
		}
	}
	return owners
}

func discoverSystemdUserUnits() []LaunchAgent {
	var dirs []struct {
		path  string
		scope string
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, struct {
			path  string
			scope string
		}{path: filepath.Join(home, ".config", "systemd", "user"), scope: "user"})
	}
	dirs = append(dirs, struct {
		path  string
		scope string
	}{path: "/etc/systemd/system", scope: "system"})

	var agents []LaunchAgent
	for _, d := range dirs {
		entries, err := os.ReadDir(d.path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			full := filepath.Join(d.path, e.Name())
			prog := ""
			if raw, err := os.ReadFile(full); err == nil {
				sc := bufio.NewScanner(bytes.NewReader(raw))
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if strings.HasPrefix(line, "ExecStart=") {
						prog = strings.TrimPrefix(line, "ExecStart=")
						break
					}
				}
			}
			agents = append(agents, LaunchAgent{
				Label:   strings.TrimSuffix(e.Name(), ".service"),
				Path:    full,
				Program: prog,
				Scope:   d.scope,
			})
		}
	}
	return agents
}
