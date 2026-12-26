package collect

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

type signInfo struct {
	signedBy string
	teamID   string
}

var (
	signMu    sync.Mutex
	signCache = make(map[string]signInfo)
)

// enrichProcessProvenance attaches PPID, BinaryPath, and (on macOS) cached
// code-signing Authority / TeamIdentifier metadata for flagged external connections.
func enrichProcessProvenance(conns []Connection) {
	if len(conns) == 0 {
		return
	}
	if runtime.GOOS == "linux" {
		for i := range conns {
			if conns[i].PID <= 0 || conns[i].PPID > 0 {
				continue
			}
			if raw, err := os.ReadFile("/proc/" + strconv.Itoa(conns[i].PID) + "/stat"); err == nil {
				conns[i].PPID = parseLinuxPPID(string(raw))
			}
		}
		return
	}
	if runtime.GOOS != "darwin" {
		return
	}

	// Single batched codesign sweep capped at 15 unique interesting binaries.
	checked := 0
	for i := range conns {
		if conns[i].BinaryPath == "" {
			continue
		}
		if conns[i].Category != intel.CategoryTelemetry &&
			conns[i].Category != intel.CategoryDoH &&
			conns[i].Category != intel.CategoryUnknown {
			continue
		}
		bin := conns[i].BinaryPath
		signMu.Lock()
		info, ok := signCache[bin]
		signMu.Unlock()
		if !ok {
			if checked >= 15 {
				continue
			}
			checked++
			info = readDarwinCodesign(bin)
			signMu.Lock()
			signCache[bin] = info
			signMu.Unlock()
		}
		conns[i].SignedBy = info.signedBy
		conns[i].TeamID = info.teamID
	}
}

func readDarwinCodesign(path string) signInfo {
	out, err := exec.Command("codesign", "-dv", path).CombinedOutput()
	if err != nil && len(out) == 0 {
		return signInfo{}
	}
	return ParseCodesignOutput(out)
}

// ParseCodesignOutput extracts the first Authority and TeamIdentifier from `codesign -dv`.
func ParseCodesignOutput(raw []byte) signInfo {
	var info signInfo
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if info.signedBy == "" && strings.HasPrefix(line, "Authority=") {
			info.signedBy = strings.TrimSpace(strings.TrimPrefix(line, "Authority="))
		} else if info.teamID == "" && strings.HasPrefix(line, "TeamIdentifier=") {
			tid := strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
			if tid != "not set" {
				info.teamID = tid
			}
		}
	}
	return info
}

func parseLinuxPPID(stat string) int {
	closeParen := strings.LastIndexByte(stat, ')')
	if closeParen < 0 || closeParen+2 >= len(stat) {
		return 0
	}
	fields := strings.Fields(stat[closeParen+2:])
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}
