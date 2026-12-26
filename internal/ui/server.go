package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/audit"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/blocker"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/dns"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

//go:embed static/index.html
var staticFS embed.FS

// SnapshotFunc produces a live audit.Report on demand.
type SnapshotFunc func() (audit.Report, error)

// DNSStatsFunc optionally exposes live DNS sinkhole metrics on /api/dns.
type DNSStatsFunc func() dns.Stats

// NewHandler returns an http.Handler serving the embedded dashboard and JSON/Markdown APIs.
func NewHandler(snap SnapshotFunc) http.Handler {
	return NewHandlerWithDNS(snap, nil)
}

// NewHandlerWithDNS returns an http.Handler with optional live DNS Shield stats.
func NewHandlerWithDNS(snap SnapshotFunc, dnsStats DNSStatsFunc) http.Handler {
	sub, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		report, err := snap()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="unphone-audit.json"`)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	})
	mux.HandleFunc("/api/audit.md", func(w http.ResponseWriter, r *http.Request) {
		report, err := snap()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="unphone-audit.md"`)
		_, _ = w.Write([]byte(audit.RenderMarkdown(report)))
	})
	mux.HandleFunc("/api/dns", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if dnsStats == nil {
			_, _ = w.Write([]byte(`{"active":false}` + "\n"))
			return
		}
		st := dnsStats()
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"active": true, "stats": st})
	})
	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		format := r.URL.Query().Get("format")
		if format == "" {
			format = "hosts"
		}
		out, err := blocker.Render(format, intel.TelemetryDomains())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	})
	return mux
}
