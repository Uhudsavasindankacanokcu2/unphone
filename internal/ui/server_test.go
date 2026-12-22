package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/audit"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/collect"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

func TestUIEndpoints(t *testing.T) {
	h := NewHandler(func() (audit.Report, error) {
		return audit.Build([]collect.Connection{
			{Process: "Chrome", PID: 100, Proto: "tcp", RemoteIP: "1.2.3.4", Hostname: "sentry.io", RemotePort: 443, Category: intel.CategoryTelemetry, Vendor: "Sentry"},
		}, nil), nil
	})

	r1 := httptest.NewRecorder()
	h.ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/", nil))
	if r1.Code != http.StatusOK || !strings.Contains(r1.Body.String(), "unphone") {
		t.Fatalf("GET / failed: %d", r1.Code)
	}

	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/api/audit", nil))
	if r2.Code != http.StatusOK || !strings.Contains(r2.Body.String(), "sentry.io") {
		t.Fatalf("GET /api/audit failed: %d %s", r2.Code, r2.Body.String())
	}

	r3 := httptest.NewRecorder()
	h.ServeHTTP(r3, httptest.NewRequest(http.MethodGet, "/api/audit.md", nil))
	if r3.Code != http.StatusOK || !strings.Contains(r3.Body.String(), "# unphone privacy audit") {
		t.Fatalf("GET /api/audit.md failed: %d %s", r3.Code, r3.Body.String())
	}
}
