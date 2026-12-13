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

func collectDarwin() ([]Connection, error) {
	out, err := exec.Command("lsof", "-nP", "-iTCP", "-iUDP", "-F", "pcuPnT").Output()
	if err != nil {
		// lsof can return exit code 1 when some rows are inaccessible; still parse stdout if non-empty.
		if len(out) == 0 {
			return nil, err
		}
	}
	conns := ParseLsofFieldOutput(out)
	binPaths := darwinProcessPaths()
	for i := range conns {
		if p, ok := binPaths[conns[i].PID]; ok {
			conns[i].BinaryPath = p
		}
	}
	return conns, nil
}

// ParseLsofFieldOutput parses `lsof -nP -iTCP -iUDP -F pcuPnT` output into active
// remote connections (skipping LISTEN sockets and wildcard endpoints).
func ParseLsofFieldOutput(raw []byte) []Connection {
	var (
		conns   []Connection
		curPID  int
		curProc string
		curUser string
		curProt string
		curName string
		curSt   string
	)

	flush := func() {
		if curName == "" || curPID == 0 {
			return
		}
		if curSt == "LISTEN" {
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
	return conns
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

func darwinProcessPaths() map[int]string {
	out, err := exec.Command("ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return nil
	}
	m := make(map[int]string)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		pidStr, path, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(pidStr)); err == nil {
			m[pid] = strings.TrimSpace(path)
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
			if raw, err := os.ReadFile(full); err == nil {
				prog = extractPlistString(string(raw), "Program")
				if prog == "" {
					prog = extractPlistFirstArg(string(raw))
				}
			}
			agents = append(agents, LaunchAgent{
				Label:   label,
				Path:    full,
				Program: prog,
				Scope:   d.scope,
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
