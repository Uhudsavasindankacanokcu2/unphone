package intel

import "testing"

func TestClassifyLabelBoundarySafety(t *testing.T) {
	cases := []struct {
		input string
		cat   Category
		rule  string
	}{
		{"o12345.ingest.sentry.io", CategoryTelemetry, "ingest.sentry.io"},
		{"sub.sentry.io.", CategoryTelemetry, "sentry.io"},
		{"not-sentry.io", CategoryUnknown, ""},
		{"fake-google-analytics.com", CategoryUnknown, ""},
		{"api.anthropic.com", CategoryAIAPI, "api.anthropic.com"},
		{"api.openai.com", CategoryAIAPI, "api.openai.com"},
		{"vortex.data.microsoft.com", CategoryTelemetry, "vortex.data.microsoft.com"},
		{"cc-api-data.adobe.io", CategoryTelemetry, "cc-api-data.adobe.io"},
		{"telemetry.internal-corp.net", CategoryTelemetry, "telemetry"},
		{"127.0.0.1", CategoryLocal, ""},
		{"192.168.1.50", CategoryLocal, ""},
		{"8.8.8.8", CategoryDoH, "8.8.8.8"},
		{"dns.google", CategoryDoH, "dns.google"},
		{"cloudflare-dns.com", CategoryDoH, "cloudflare-dns.com"},
		{"inscape.tv", CategoryTelemetry, "inscape.tv"},
		{"telemetry.cursor.sh", CategoryTelemetry, "telemetry.cursor.sh"},
		{"myhost.local", CategoryLocal, ""},
		{"objects.githubusercontent.com", CategoryCloud, "githubusercontent.com"},
	}

	for _, tc := range cases {
		info := Classify(tc.input)
		if info.Category != tc.cat {
			t.Errorf("Classify(%q): got category %q, want %q (%+v)", tc.input, info.Category, tc.cat, info)
		}
		if tc.rule != "" && info.Rule != tc.rule {
			t.Errorf("Classify(%q): got rule %q, want %q", tc.input, info.Rule, tc.rule)
		}
	}
}

func TestRuleCountAndTelemetryDomains(t *testing.T) {
	if RuleCount() < 280 {
		t.Fatalf("expected >=280 curated rules, got %d", RuleCount())
	}
	tds := TelemetryDomains()
	if len(tds) < 220 {
		t.Fatalf("expected >=220 telemetry domains, got %d", len(tds))
	}
	for i := 1; i < len(tds); i++ {
		if tds[i] < tds[i-1] {
			t.Fatalf("TelemetryDomains not sorted: %q < %q", tds[i], tds[i-1])
		}
	}
}

func BenchmarkClassify(b *testing.B) {
	domains := []string{
		"o12345.ingest.sentry.io",
		"api.anthropic.com",
		"vortex.data.microsoft.com",
		"not-sentry.io",
		"objects.githubusercontent.com",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Classify(domains[i%len(domains)])
	}
}
