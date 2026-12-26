package audit

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/collect"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

// Report captures a deterministic privacy exposure snapshot.
type Report struct {
	Timestamp        time.Time             `json:"timestamp"`
	Score            int                   `json:"score"`
	Grade            string                `json:"grade"`
	TotalConns       int                   `json:"total_connections"`
	Telemetry        int                   `json:"telemetry_connections"`
	DoH              int                   `json:"doh_connections"`
	AIAPI            int                   `json:"ai_api_connections"`
	CloudInfra       int                   `json:"cloud_infra_connections"`
	Unknown          int                   `json:"unknown_connections"`
	PlaintextHTTP    int                   `json:"plaintext_http_connections"`
	ExposedListeners int                   `json:"exposed_listeners"`
	AgentsCount      int                   `json:"persistence_agents"`
	TopProcesses     []ProcessSummary      `json:"top_processes"`
	Connections      []collect.Connection  `json:"connections"`
	Listeners        []collect.Listener    `json:"listeners,omitempty"`
	Agents           []collect.LaunchAgent `json:"agents,omitempty"`
}

// ProcessSummary aggregates outbound activity for one process.
type ProcessSummary struct {
	Process   string `json:"process"`
	Total     int    `json:"total"`
	Telemetry int    `json:"telemetry"`
	AIAPI     int    `json:"ai_api"`
	Unknown   int    `json:"unknown"`
}

// Build computes a transparent 0-100 privacy score (100 = cleanest).
func Build(conns []collect.Connection, agents []collect.LaunchAgent) Report {
	return BuildFull(conns, nil, agents)
}

// BuildFull computes a privacy report including listening socket exposure.
func BuildFull(conns []collect.Connection, listeners []collect.Listener, agents []collect.LaunchAgent) Report {
	r := Report{
		Timestamp:   time.Now().UTC(),
		TotalConns:  len(conns),
		AgentsCount: len(agents),
		Connections: conns,
		Listeners:   listeners,
		Agents:      agents,
	}

	procMap := make(map[string]*ProcessSummary)
	for _, c := range conns {
		pm := procMap[c.Process]
		if pm == nil {
			pm = &ProcessSummary{Process: c.Process}
			procMap[c.Process] = pm
		}
		pm.Total++
		if c.RemotePort == 80 && c.Category != intel.CategoryLocal {
			r.PlaintextHTTP++
		}
		switch c.Category {
		case intel.CategoryTelemetry:
			r.Telemetry++
			pm.Telemetry++
		case intel.CategoryDoH:
			r.DoH++
		case intel.CategoryAIAPI:
			r.AIAPI++
			pm.AIAPI++
		case intel.CategoryCloud:
			r.CloudInfra++
		case intel.CategoryUnknown:
			r.Unknown++
			pm.Unknown++
		}
	}

	suspiciousAgents := 0
	for _, a := range agents {
		if a.SuspiciousPath {
			suspiciousAgents++
		}
	}
	for _, l := range listeners {
		if l.ExposedLAN {
			r.ExposedListeners++
		}
	}

	r.TopProcesses = make([]ProcessSummary, 0, len(procMap))
	for _, pm := range procMap {
		r.TopProcesses = append(r.TopProcesses, *pm)
	}
	sort.Slice(r.TopProcesses, func(i, j int) bool {
		if r.TopProcesses[i].Telemetry != r.TopProcesses[j].Telemetry {
			return r.TopProcesses[i].Telemetry > r.TopProcesses[j].Telemetry
		}
		return r.TopProcesses[i].Total > r.TopProcesses[j].Total
	})

	score := 100
	score -= min(r.Telemetry*8, 48)
	score -= min(r.PlaintextHTTP*6, 18)
	score -= min(r.Unknown*2, 20)
	score -= min(r.ExposedListeners*3, 12)
	score -= min(suspiciousAgents*10, 20)
	if r.AgentsCount > 10 {
		score -= min((r.AgentsCount - 10), 14)
	}
	if score < 0 {
		score = 0
	}
	r.Score = score
	switch {
	case score >= 90:
		r.Grade = "A"
	case score >= 75:
		r.Grade = "B"
	case score >= 60:
		r.Grade = "C"
	case score >= 40:
		r.Grade = "D"
	default:
		r.Grade = "F"
	}
	return r
}

// RenderMarkdown formats r as a concise Markdown audit report.
func RenderMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# unphone privacy audit\n\n")
	fmt.Fprintf(&b, "- Score: **%d/100** (Grade %s)\n", r.Score, r.Grade)
	fmt.Fprintf(&b, "- Active remote connections: %d (telemetry: %d, doh: %d, ai_api: %d, plaintext HTTP: %d, unknown: %d)\n",
		r.TotalConns, r.Telemetry, r.DoH, r.AIAPI, r.PlaintextHTTP, r.Unknown)
	fmt.Fprintf(&b, "- Listening sockets exposed on LAN: %d\n", r.ExposedListeners)
	fmt.Fprintf(&b, "- Persistence agents inspected: %d\n\n", r.AgentsCount)

	if len(r.TopProcesses) > 0 {
		b.WriteString("## Top processes\n\n")
		b.WriteString("| Process | Total | Telemetry | AI API | Unknown |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: |\n")
		for i, p := range r.TopProcesses {
			if i >= 15 {
				break
			}
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", p.Process, p.Total, p.Telemetry, p.AIAPI, p.Unknown)
		}
	}
	return b.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
