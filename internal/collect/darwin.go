package collect

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func collectDarwinFull() ([]Connection, []Listener, error) {
	out, err := exec.Command("lsof", "-nP", "-iTCP", "-iUDP", "-F", "pcuPnT").Output()
	if err != nil {
		if len(out) == 0 {
			return nil, nil, err
		}
	}
	conns, listeners := ParseLsofFieldOutputFull(out)
	procMeta := darwinProcessMeta()
	for i := range conns {
		if m, ok := procMeta[conns[i].PID]; ok {
			conns[i].BinaryPath = m.path
			conns[i].PPID = m.ppid
		}
	}
	return conns, listeners, nil
}

// ParseLsofFieldOutput parses `lsof -nP -iTCP -iUDP -F pcuPnT` output into active
// remote connections (skipping LISTEN sockets and wildcard endpoints).
func ParseLsofFieldOutput(raw []byte) []Connection {
	conns, _ := ParseLsofFieldOutputFull(raw)
	return conns
}

// ParseLsofFieldOutputFull returns both active remote connections and listening sockets.
func ParseLsofFieldOutputFull(raw []byte) ([]Connection, []Listener) {
	var (
		conns     []Connection
		listeners []Listener
		curPID    int
		curProc   string
		curUser   string
		curProt   string
		curName   string
		curSt     string
	)

	flush := func() {
		if curName == "" || curPID == 0 {
			return
		}
		if curSt == "LISTEN" {
			addr, port, ok := splitListenEndpoint(curName)
			if ok && port > 0 {
				listeners = append(listeners, Listener{
					PID:        curPID,
					Process:    curProc,
					Proto:      strings.ToLower(curProt),
					Addr:       addr,
					Port:       port,
					ExposedLAN: isExposedBind(addr),
				})
			}
			curName = ""
			curSt = ""
			return
		}
		localAddr, remIP, remPort, ok := splitLsofName(curName)
		if !ok || remIP == "" || remPort == 0 || remIP == "*" {
			return
		}
		conns = append(conns, Connection{
			PID:        curPID,
			Process:    curProc,
			User:       curUser,
			Proto:      strings.ToLower(curProt),
			LocalAddr:  localAddr,
			RemoteIP:   remIP,
			RemotePort: remPort,
			State:      curSt,
		})
		curName = ""
		curSt = ""
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			flush()
			curPID, _ = strconv.Atoi(val)
			curProc = ""
			curUser = ""
			curProt = ""
		case 'c':
			curProc = val
		case 'u':
			curUser = val
		case 'P':
			if curName != "" {
				flush()
			}
			curProt = val
		case 'n':
			if curName != "" {
				flush()
			}
			curName = val
		case 'T':
			if strings.HasPrefix(val, "ST=") {
				curSt = strings.TrimPrefix(val, "ST=")
			}
		}
	}
	flush()
	return conns, listeners
}

func splitListenEndpoint(name string) (string, int, bool) {
	s := strings.TrimSpace(name)
	if strings.Contains(s, "->") {
		return "", 0, false
	}
	if strings.HasPrefix(s, "[") {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx < 0 || closeIdx+2 > len(s) || s[closeIdx+1] != ':' {
			return "", 0, false
		}
		port, err := strconv.Atoi(s[closeIdx+2:])
		if err != nil {
			return "", 0, false
		}
		return s[1:closeIdx], port, true
	}
	colon := strings.LastIndexByte(s, ':')
	if colon < 0 || colon+1 >= len(s) {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[colon+1:])
	if err != nil {
		return "", 0, false
	}
	return s[:colon], port, true
}

func splitLsofName(name string) (localAddr, remIP string, remPort int, ok bool) {
	parts := strings.Split(name, "->")
	if len(parts) != 2 {
		return "", "", 0, false
	}
	localAddr = strings.TrimSpace(parts[0])
	remote := strings.TrimSpace(parts[1])
	// Handle IPv6 bracket format: [2001:db8::1]:443
	if strings.HasPrefix(remote, "[") {
		closeIdx := strings.IndexByte(remote, ']')
		if closeIdx < 0 || closeIdx+2 > len(remote) || remote[closeIdx+1] != ':' {
			return "", "", 0, false
		}
		remIP = remote[1:closeIdx]
		port, err := strconv.Atoi(remote[closeIdx+2:])
		if err != nil {
			return "", "", 0, false
		}
		return localAddr, remIP, port, true
	}
	colon := strings.LastIndexByte(remote, ':')
	if colon <= 0 || colon+1 >= len(remote) {
		return "", "", 0, false
	}
	remIP = remote[:colon]
	port, err := strconv.Atoi(remote[colon+1:])
	if err != nil {
		return "", "", 0, false
	}
	return localAddr, remIP, port, true
}

type darwinProc struct {
	ppid int
	path string
}

func darwinProcessMeta() map[int]darwinProc {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,comm=").Output()
	if err != nil {
		return nil
	}
	m := make(map[int]darwinProc)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		pidStr, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		ppidStr, path, ok := strings.Cut(rest, " ")
		if !ok {
			continue
		}
		pid, err1 := strconv.Atoi(strings.TrimSpace(pidStr))
		ppid, err2 := strconv.Atoi(strings.TrimSpace(ppidStr))
		if err1 == nil && err2 == nil {
			m[pid] = darwinProc{ppid: ppid, path: strings.TrimSpace(path)}
		}
	}
	return m
}

// discoverLaunchAgents inspects strictly ~/Library/LaunchAgents and /Library/LaunchAgents
// (never touching TCC-protected user folders like Documents, Pictures, or Music).
func discoverLaunchAgents() []LaunchAgent {
	var agents []LaunchAgent
	dirs := []struct {
		path  string
		scope string
	}{
		{path: "/Library/LaunchAgents", scope: "system"},
		{path: "/Library/LaunchDaemons", scope: "daemon"},
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, struct {
			path  string
			scope string
		}{path: filepath.Join(home, "Library", "LaunchAgents"), scope: "user"})
	}

	for _, d := range dirs {
		entries, err := os.ReadDir(d.path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			full := filepath.Join(d.path, e.Name())
			label := strings.TrimSuffix(e.Name(), ".plist")
			prog := ""
			var runAtLoad, keepAlive bool
			if raw, err := os.ReadFile(full); err == nil {
				xml := string(raw)
				prog = extractPlistString(xml, "Program")
				if prog == "" {
					prog = extractPlistFirstArg(xml)
				}
				runAtLoad = extractPlistBool(xml, "RunAtLoad")
				keepAlive = extractPlistBool(xml, "KeepAlive")
			}
			agents = append(agents, LaunchAgent{
				Label:     label,
				Path:      full,
				Program:   prog,
				Scope:     d.scope,
				RunAtLoad: runAtLoad,
				KeepAlive: keepAlive,
			})
		}
	}
	return agents
}

func extractPlistString(xml, key string) string {
	needle := "<key>" + key + "</key>"
	idx := strings.Index(xml, needle)
	if idx < 0 {
		return ""
	}
	rest := xml[idx+len(needle):]
	s := strings.Index(rest, "<string>")
	e := strings.Index(rest, "</string>")
	if s < 0 || e < 0 || e <= s+len("<string>") {
		return ""
	}
	return strings.TrimSpace(rest[s+len("<string>") : e])
}

func extractPlistBool(xml, key string) bool {
	needle := "<key>" + key + "</key>"
	idx := strings.Index(xml, needle)
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(xml[idx+len(needle):])
	return strings.HasPrefix(rest, "<true/>") || strings.HasPrefix(rest, "<true />")
}

func extractPlistFirstArg(xml string) string {
	needle := "<key>ProgramArguments</key>"
	idx := strings.Index(xml, needle)
	if idx < 0 {
		return ""
	}
	rest := xml[idx+len(needle):]
	s := strings.Index(rest, "<string>")
	e := strings.Index(rest, "</string>")
	if s < 0 || e < 0 || e <= s+len("<string>") {
		return ""
	}
	return strings.TrimSpace(rest[s+len("<string>") : e])
}
