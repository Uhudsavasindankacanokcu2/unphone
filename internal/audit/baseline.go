package audit

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/collect"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

// BaselineDiff summarizes new privacy exposure items compared against a saved baseline.
type BaselineDiff struct {
	NewTelemetry []collect.Connection  `json:"new_telemetry,omitempty"`
	NewDoH       []collect.Connection  `json:"new_doh,omitempty"`
	NewListeners []collect.Listener    `json:"new_listeners,omitempty"`
	NewAgents    []collect.LaunchAgent `json:"new_agents,omitempty"`
}

// SaveBaseline writes report to path as indented JSON.
func SaveBaseline(path string, r Report) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// LoadBaseline reads a saved Report JSON baseline from path.
func LoadBaseline(path string) (Report, error) {
	var r Report
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	return r, err
}

// DiffBaseline compares cur against old and reports newly appearing telemetry,
// DoH bypass connections, listening sockets, and persistence agents.
func DiffBaseline(old, cur Report) BaselineDiff {
	connKey := func(c collect.Connection) string {
		dest := c.Hostname
		if dest == "" {
			dest = c.RemoteIP
		}
		return fmt.Sprintf("%s|%s|%d", c.Process, dest, c.RemotePort)
	}
	oldConns := make(map[string]bool, len(old.Connections))
	for _, c := range old.Connections {
		oldConns[connKey(c)] = true
	}

	var diff BaselineDiff
	seenNew := make(map[string]bool)
	for _, c := range cur.Connections {
		k := connKey(c)
		if oldConns[k] || seenNew[k] {
			continue
		}
		seenNew[k] = true
		switch c.Category {
		case intel.CategoryTelemetry:
			diff.NewTelemetry = append(diff.NewTelemetry, c)
		case intel.CategoryDoH:
			diff.NewDoH = append(diff.NewDoH, c)
		}
	}

	listenKey := func(l collect.Listener) string {
		return fmt.Sprintf("%s|%s|%d", l.Proto, l.Addr, l.Port)
	}
	oldListeners := make(map[string]bool, len(old.Listeners))
	for _, l := range old.Listeners {
		oldListeners[listenKey(l)] = true
	}
	for _, l := range cur.Listeners {
		if !oldListeners[listenKey(l)] {
			diff.NewListeners = append(diff.NewListeners, l)
		}
	}

	oldAgents := make(map[string]bool, len(old.Agents))
	for _, a := range old.Agents {
		oldAgents[a.Path] = true
	}
	for _, a := range cur.Agents {
		if !oldAgents[a.Path] {
			diff.NewAgents = append(diff.NewAgents, a)
		}
	}
	return diff
}
