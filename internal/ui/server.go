package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/audit"
)

//go:embed static/index.html
var staticFS embed.FS

// SnapshotFunc produces a live audit.Report on demand.
type SnapshotFunc func() (audit.Report, error)

// NewHandler returns an http.Handler serving the embedded dashboard and JSON/Markdown APIs.
func NewHandler(snap SnapshotFunc) http.Handler {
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
	return mux
}
