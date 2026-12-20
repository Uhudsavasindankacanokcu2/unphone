package audit

import (
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/collect"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

func TestBuildScoringAndMarkdown(t *testing.T) {
	conns := []collect.Connection{
		{Process: "Chrome", RemotePort: 443, Category: intel.CategoryTelemetry},
		{Process: "Chrome", RemotePort: 80, Category: intel.CategoryTelemetry},
		{Process: "claude", RemotePort: 443, Category: intel.CategoryAIAPI},
		{Process: "app", RemotePort: 443, Category: intel.CategoryUnknown},
	}
	r := Build(conns, []collect.LaunchAgent{{Label: "com.test.agent"}})
	if r.Score != 100-16-6-2 {
		t.Fatalf("unexpected score: %d (want 76)", r.Score)
	}
	if r.Grade != "B" {
		t.Fatalf("unexpected grade: %q", r.Grade)
	}
	md := RenderMarkdown(r)
	if !strings.Contains(md, "76/100") || !strings.Contains(md, "| Chrome |") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}
}
