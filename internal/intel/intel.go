package intel

import (
	"net"
	"strings"
)

// Category classifies an outbound destination domain or IP.
type Category string

const (
	CategoryTelemetry Category = "telemetry"
	CategoryAIAPI     Category = "ai_api"
	CategoryCloud     Category = "cloud_infra"
	CategoryLocal     Category = "local"
	CategoryUnknown   Category = "unknown"
)

// Info describes the classification result for a domain or IP.
type Info struct {
	Category Category `json:"category"`
	Vendor   string   `json:"vendor"`
	Rule     string   `json:"rule,omitempty"`
	Severity string   `json:"severity,omitempty"` // high, medium, low, info
}

type rule struct {
	vendor   string
	category Category
	severity string
}

var domainRules = map[string]rule{
	// Apple telemetry & metrics
	"metrics.icloud.com":                {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"metrics.apple.com":                 {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"xp.apple.com":                      {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"securemetrics.apple.com":           {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"idiagnostics.apple.com":            {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"diagnostics.apple.com":             {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"feedbackws.icloud.com":             {vendor: "Apple", category: CategoryTelemetry, severity: "low"},
	"iadsdk.apple.com":                  {vendor: "Apple Ads", category: CategoryTelemetry, severity: "high"},
	"advertising.apple.com":             {vendor: "Apple Ads", category: CategoryTelemetry, severity: "high"},
	"ca.iadsdk.apple.com":               {vendor: "Apple Ads", category: CategoryTelemetry, severity: "high"},
	"stocks-analytics-events.apple.com": {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"news-analytics-events.apple.com":   {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},

	// Microsoft / VS Code / Windows telemetry
	"vortex.data.microsoft.com":        {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"vortex-win.data.microsoft.com":    {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"telemetry.microsoft.com":          {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"events.data.microsoft.com":        {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"dc.services.visualstudio.com":     {vendor: "Microsoft VS Code", category: CategoryTelemetry, severity: "medium"},
	"mobile.events.data.microsoft.com": {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"settings-win.data.microsoft.com":  {vendor: "Microsoft", category: CategoryTelemetry, severity: "medium"},
	"watson.telemetry.microsoft.com":   {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"oca.telemetry.microsoft.com":      {vendor: "Microsoft", category: CategoryTelemetry, severity: "high"},
	"aria.microsoft.com":               {vendor: "Microsoft", category: CategoryTelemetry, severity: "medium"},
	"in.applicationinsights.azure.com": {vendor: "Microsoft AppInsights", category: CategoryTelemetry, severity: "medium"},
	"dc.applicationinsights.azure.com": {vendor: "Microsoft AppInsights", category: CategoryTelemetry, severity: "medium"},
	"monitor.azure.com":                {vendor: "Microsoft Azure", category: CategoryTelemetry, severity: "low"},
	"telemetry.vscode.dev":             {vendor: "Microsoft VS Code", category: CategoryTelemetry, severity: "medium"},

	// Adobe telemetry
	"cc-api-data.adobe.io":  {vendor: "Adobe", category: CategoryTelemetry, severity: "high"},
	"adobedc.net":           {vendor: "Adobe", category: CategoryTelemetry, severity: "high"},
	"omtrdc.net":            {vendor: "Adobe Analytics", category: CategoryTelemetry, severity: "high"},
	"demdex.net":            {vendor: "Adobe Audience Manager", category: CategoryTelemetry, severity: "high"},
	"2o7.net":               {vendor: "Adobe Omniture", category: CategoryTelemetry, severity: "high"},
	"everesttech.net":       {vendor: "Adobe Advertising", category: CategoryTelemetry, severity: "high"},
	"hb.omtrdc.net":         {vendor: "Adobe Analytics", category: CategoryTelemetry, severity: "high"},
	"sstats.adobe.com":      {vendor: "Adobe", category: CategoryTelemetry, severity: "high"},
	"adobe-dns-2.adobe.com": {vendor: "Adobe", category: CategoryTelemetry, severity: "medium"},
	"genuine.adobe.com":     {vendor: "Adobe Genuine", category: CategoryTelemetry, severity: "medium"},

	// Google Analytics / Firebase / Crashlytics / Ads
	"google-analytics.com":                 {vendor: "Google Analytics", category: CategoryTelemetry, severity: "high"},
	"analytics.google.com":                 {vendor: "Google Analytics", category: CategoryTelemetry, severity: "high"},
	"googletagmanager.com":                 {vendor: "Google Tag Manager", category: CategoryTelemetry, severity: "high"},
	"doubleclick.net":                      {vendor: "Google Ads", category: CategoryTelemetry, severity: "high"},
	"googlesyndication.com":                {vendor: "Google Ads", category: CategoryTelemetry, severity: "high"},
	"googleadservices.com":                 {vendor: "Google Ads", category: CategoryTelemetry, severity: "high"},
	"pagead2.googlesyndication.com":        {vendor: "Google Ads", category: CategoryTelemetry, severity: "high"},
	"firebaselogging-pa.googleapis.com":    {vendor: "Google Firebase", category: CategoryTelemetry, severity: "high"},
	"firebaseinstallations.googleapis.com": {vendor: "Google Firebase", category: CategoryTelemetry, severity: "medium"},
	"crashlytics.com":                      {vendor: "Google Crashlytics", category: CategoryTelemetry, severity: "medium"},
	"crashlyticsreports-pa.googleapis.com": {vendor: "Google Crashlytics", category: CategoryTelemetry, severity: "medium"},
	"app-measurement.com":                  {vendor: "Google Firebase", category: CategoryTelemetry, severity: "high"},
	"play.googleapis.com":                  {vendor: "Google Play", category: CategoryTelemetry, severity: "low"},
	"safebrowsing.googleapis.com":          {vendor: "Google SafeBrowsing", category: CategoryTelemetry, severity: "low"},

	// Developer & product telemetry SaaS
	"sentry.io":                         {vendor: "Sentry", category: CategoryTelemetry, severity: "medium"},
	"ingest.sentry.io":                  {vendor: "Sentry", category: CategoryTelemetry, severity: "medium"},
	"ingest.us.sentry.io":               {vendor: "Sentry", category: CategoryTelemetry, severity: "medium"},
	"ingest.de.sentry.io":               {vendor: "Sentry", category: CategoryTelemetry, severity: "medium"},
	"browser-intake-datadoghq.com":      {vendor: "Datadog", category: CategoryTelemetry, severity: "medium"},
	"browser-intake-us5-datadoghq.com":  {vendor: "Datadog", category: CategoryTelemetry, severity: "medium"},
	"logs.browser-intake-datadoghq.com": {vendor: "Datadog", category: CategoryTelemetry, severity: "medium"},
	"http-intake.logs.datadoghq.com":    {vendor: "Datadog", category: CategoryTelemetry, severity: "medium"},
	"amplitude.com":                     {vendor: "Amplitude", category: CategoryTelemetry, severity: "high"},
	"api2.amplitude.com":                {vendor: "Amplitude", category: CategoryTelemetry, severity: "high"},
	"mixpanel.com":                      {vendor: "Mixpanel", category: CategoryTelemetry, severity: "high"},
	"api.mixpanel.com":                  {vendor: "Mixpanel", category: CategoryTelemetry, severity: "high"},
	"segment.io":                        {vendor: "Segment", category: CategoryTelemetry, severity: "high"},
	"segment.com":                       {vendor: "Segment", category: CategoryTelemetry, severity: "high"},
	"api.segment.io":                    {vendor: "Segment", category: CategoryTelemetry, severity: "high"},
	"cdn.segment.com":                   {vendor: "Segment", category: CategoryTelemetry, severity: "high"},
	"posthog.com":                       {vendor: "PostHog", category: CategoryTelemetry, severity: "medium"},
	"us.i.posthog.com":                  {vendor: "PostHog", category: CategoryTelemetry, severity: "medium"},
	"eu.i.posthog.com":                  {vendor: "PostHog", category: CategoryTelemetry, severity: "medium"},
	"bugsnag.com":                       {vendor: "Bugsnag", category: CategoryTelemetry, severity: "medium"},
	"notify.bugsnag.com":                {vendor: "Bugsnag", category: CategoryTelemetry, severity: "medium"},
	"rollbar.com":                       {vendor: "Rollbar", category: CategoryTelemetry, severity: "medium"},
	"honeybadger.io":                    {vendor: "Honeybadger", category: CategoryTelemetry, severity: "medium"},
	"statsig.com":                       {vendor: "Statsig", category: CategoryTelemetry, severity: "medium"},
	"statsigapi.net":                    {vendor: "Statsig", category: CategoryTelemetry, severity: "medium"},
	"featuregates.org":                  {vendor: "Statsig", category: CategoryTelemetry, severity: "medium"},
	"launchdarkly.com":                  {vendor: "LaunchDarkly", category: CategoryTelemetry, severity: "medium"},
	"events.launchdarkly.com":           {vendor: "LaunchDarkly", category: CategoryTelemetry, severity: "medium"},
	"fullstory.com":                     {vendor: "FullStory", category: CategoryTelemetry, severity: "high"},
	"hotjar.com":                        {vendor: "Hotjar", category: CategoryTelemetry, severity: "high"},
	"hotjar.io":                         {vendor: "Hotjar", category: CategoryTelemetry, severity: "high"},
	"heap.io":                           {vendor: "Heap", category: CategoryTelemetry, severity: "high"},
	"heapanalytics.com":                 {vendor: "Heap", category: CategoryTelemetry, severity: "high"},
	"newrelic.com":                      {vendor: "New Relic", category: CategoryTelemetry, severity: "medium"},
	"nr-data.net":                       {vendor: "New Relic", category: CategoryTelemetry, severity: "medium"},
	"telemetrydeck.com":                 {vendor: "TelemetryDeck", category: CategoryTelemetry, severity: "medium"},
	"pendo.io":                          {vendor: "Pendo", category: CategoryTelemetry, severity: "high"},
	"intercom.io":                       {vendor: "Intercom", category: CategoryTelemetry, severity: "medium"},
	"api-iam.intercom.io":               {vendor: "Intercom", category: CategoryTelemetry, severity: "medium"},
	"braze.com":                         {vendor: "Braze", category: CategoryTelemetry, severity: "high"},
	"appsflyer.com":                     {vendor: "AppsFlyer", category: CategoryTelemetry, severity: "high"},
	"adjust.com":                        {vendor: "Adjust", category: CategoryTelemetry, severity: "high"},
	"branch.io":                         {vendor: "Branch", category: CategoryTelemetry, severity: "high"},
	"app.link":                          {vendor: "Branch", category: CategoryTelemetry, severity: "medium"},
	"rudderstack.com":                   {vendor: "RudderStack", category: CategoryTelemetry, severity: "high"},
	"rudderlabs.com":                    {vendor: "RudderStack", category: CategoryTelemetry, severity: "high"},
	"plausible.io":                      {vendor: "Plausible", category: CategoryTelemetry, severity: "low"},
	"logrocket.io":                      {vendor: "LogRocket", category: CategoryTelemetry, severity: "high"},
	"logrocket.com":                     {vendor: "LogRocket", category: CategoryTelemetry, severity: "high"},
	"clarity.ms":                        {vendor: "Microsoft Clarity", category: CategoryTelemetry, severity: "high"},
	"mouseflow.com":                     {vendor: "Mouseflow", category: CategoryTelemetry, severity: "high"},
	"scorecardresearch.com":             {vendor: "Comscore", category: CategoryTelemetry, severity: "high"},
	"quantserve.com":                    {vendor: "Quantcast", category: CategoryTelemetry, severity: "high"},
	"criteo.com":                        {vendor: "Criteo", category: CategoryTelemetry, severity: "high"},
	"taboola.com":                       {vendor: "Taboola", category: CategoryTelemetry, severity: "high"},
	"outbrain.com":                      {vendor: "Outbrain", category: CategoryTelemetry, severity: "high"},
	"adsrvr.org":                        {vendor: "The Trade Desk", category: CategoryTelemetry, severity: "high"},
	"pubmatic.com":                      {vendor: "PubMatic", category: CategoryTelemetry, severity: "high"},
	"rubiconproject.com":                {vendor: "Magnite", category: CategoryTelemetry, severity: "high"},
	"openx.net":                         {vendor: "OpenX", category: CategoryTelemetry, severity: "high"},
	"adnxs.com":                         {vendor: "Xandr", category: CategoryTelemetry, severity: "high"},
	"amazon-adsystem.com":               {vendor: "Amazon Ads", category: CategoryTelemetry, severity: "high"},

	// Social & mobile SDKs
	"graph.facebook.com":    {vendor: "Meta", category: CategoryTelemetry, severity: "medium"},
	"pixel.facebook.com":    {vendor: "Meta Pixel", category: CategoryTelemetry, severity: "high"},
	"connect.facebook.net":  {vendor: "Meta", category: CategoryTelemetry, severity: "high"},
	"analytics.tiktok.com":  {vendor: "TikTok", category: CategoryTelemetry, severity: "high"},
	"log-va.tiktokv.com":    {vendor: "ByteDance", category: CategoryTelemetry, severity: "high"},
	"mon.byteoversea.com":   {vendor: "ByteDance", category: CategoryTelemetry, severity: "high"},
	"analytics.twitter.com": {vendor: "X Ads", category: CategoryTelemetry, severity: "high"},
	"ads-api.twitter.com":   {vendor: "X Ads", category: CategoryTelemetry, severity: "high"},
	"px.ads.linkedin.com":   {vendor: "LinkedIn Ads", category: CategoryTelemetry, severity: "high"},
	"snap.licdn.com":        {vendor: "LinkedIn Ads", category: CategoryTelemetry, severity: "high"},

	// Desktop apps, gaming & hardware vendors
	"telemetry.jetbrains.com":        {vendor: "JetBrains", category: CategoryTelemetry, severity: "medium"},
	"plugins.jetbrains.com":          {vendor: "JetBrains", category: CategoryTelemetry, severity: "low"},
	"data.mongodb-api.com":           {vendor: "MongoDB", category: CategoryTelemetry, severity: "medium"},
	"analytics.unity3d.com":          {vendor: "Unity", category: CategoryTelemetry, severity: "high"},
	"cdp.cloud.unity3d.com":          {vendor: "Unity", category: CategoryTelemetry, severity: "high"},
	"events.epicgames.dev":           {vendor: "Epic Games", category: CategoryTelemetry, severity: "medium"},
	"datarouter.ol.epicgames.com":    {vendor: "Epic Games", category: CategoryTelemetry, severity: "high"},
	"metrics.nvidia.com":             {vendor: "NVIDIA", category: CategoryTelemetry, severity: "high"},
	"telemetry.nvidia.com":           {vendor: "NVIDIA", category: CategoryTelemetry, severity: "high"},
	"events.gfe.nvidia.com":          {vendor: "NVIDIA", category: CategoryTelemetry, severity: "high"},
	"telemetry.logitech.com":         {vendor: "Logitech", category: CategoryTelemetry, severity: "high"},
	"logioptionsplus.com":            {vendor: "Logitech", category: CategoryTelemetry, severity: "medium"},
	"spclient.wg.spotify.com":        {vendor: "Spotify", category: CategoryTelemetry, severity: "low"},
	"adeventtracker.spotify.com":     {vendor: "Spotify Ads", category: CategoryTelemetry, severity: "high"},
	"analytics.spotify.com":          {vendor: "Spotify", category: CategoryTelemetry, severity: "medium"},
	"log-api.zoom.us":                {vendor: "Zoom", category: CategoryTelemetry, severity: "medium"},
	"telemetry.zoom.us":              {vendor: "Zoom", category: CategoryTelemetry, severity: "medium"},
	"slackb.com":                     {vendor: "Slack", category: CategoryTelemetry, severity: "low"},
	"status.discord.com":             {vendor: "Discord", category: CategoryTelemetry, severity: "low"},
	"sentry.discord.com":             {vendor: "Discord", category: CategoryTelemetry, severity: "medium"},
	"telemetry.mozilla.org":          {vendor: "Mozilla", category: CategoryTelemetry, severity: "medium"},
	"incoming.telemetry.mozilla.org": {vendor: "Mozilla", category: CategoryTelemetry, severity: "medium"},
	"safebrowsing.brave.com":         {vendor: "Brave", category: CategoryTelemetry, severity: "low"},
	"variations.brave.com":           {vendor: "Brave", category: CategoryTelemetry, severity: "low"},
	"p3a.brave.com":                  {vendor: "Brave P3A", category: CategoryTelemetry, severity: "low"},
	"metrics.icloud.com.akadns.net":  {vendor: "Apple", category: CategoryTelemetry, severity: "medium"},
	"telemetry.dropbox.com":          {vendor: "Dropbox", category: CategoryTelemetry, severity: "medium"},
	"logs.netflix.com":               {vendor: "Netflix", category: CategoryTelemetry, severity: "medium"},
	"ichnaea.netflix.com":            {vendor: "Netflix", category: CategoryTelemetry, severity: "medium"},
	"samsungcloudsolution.com":       {vendor: "Samsung TV", category: CategoryTelemetry, severity: "high"},
	"samsungads.com":                 {vendor: "Samsung Ads", category: CategoryTelemetry, severity: "high"},
	"logs.roku.com":                  {vendor: "Roku", category: CategoryTelemetry, severity: "high"},
	"scribe.logs.roku.com":           {vendor: "Roku", category: CategoryTelemetry, severity: "high"},
	"lgsmartad.com":                  {vendor: "LG TV Ads", category: CategoryTelemetry, severity: "high"},
	"ibs.lgappstv.com":               {vendor: "LG TV", category: CategoryTelemetry, severity: "high"},
	"telemetry.xiaomi.com":           {vendor: "Xiaomi", category: CategoryTelemetry, severity: "high"},
	"data.mistat.xiaomi.com":         {vendor: "Xiaomi", category: CategoryTelemetry, severity: "high"},
	"metrics.tuya.com":               {vendor: "Tuya", category: CategoryTelemetry, severity: "high"},
	"log.aliyuncs.com":               {vendor: "Alibaba Cloud Log", category: CategoryTelemetry, severity: "high"},
	"telemetry.docker.com":           {vendor: "Docker", category: CategoryTelemetry, severity: "medium"},
	"analytics.docker.com":           {vendor: "Docker", category: CategoryTelemetry, severity: "medium"},
	"api.telemetry.hashicorp.com":    {vendor: "HashiCorp", category: CategoryTelemetry, severity: "medium"},
	"checkpoint-api.hashicorp.com":   {vendor: "HashiCorp", category: CategoryTelemetry, severity: "low"},

	// AI providers
	"api.anthropic.com":                   {vendor: "Anthropic", category: CategoryAIAPI, severity: "info"},
	"anthropic.com":                       {vendor: "Anthropic", category: CategoryAIAPI, severity: "info"},
	"api.openai.com":                      {vendor: "OpenAI", category: CategoryAIAPI, severity: "info"},
	"openai.com":                          {vendor: "OpenAI", category: CategoryAIAPI, severity: "info"},
	"chatgpt.com":                         {vendor: "OpenAI", category: CategoryAIAPI, severity: "info"},
	"generativelanguage.googleapis.com":   {vendor: "Google Gemini", category: CategoryAIAPI, severity: "info"},
	"aiplatform.googleapis.com":           {vendor: "Google Vertex AI", category: CategoryAIAPI, severity: "info"},
	"api.deepseek.com":                    {vendor: "DeepSeek", category: CategoryAIAPI, severity: "info"},
	"openrouter.ai":                       {vendor: "OpenRouter", category: CategoryAIAPI, severity: "info"},
	"api.x.ai":                            {vendor: "xAI", category: CategoryAIAPI, severity: "info"},
	"api.groq.com":                        {vendor: "Groq", category: CategoryAIAPI, severity: "info"},
	"api.mistral.ai":                      {vendor: "Mistral", category: CategoryAIAPI, severity: "info"},
	"api.perplexity.ai":                   {vendor: "Perplexity", category: CategoryAIAPI, severity: "info"},
	"api2.cursor.sh":                      {vendor: "Cursor", category: CategoryAIAPI, severity: "info"},
	"api.githubcopilot.com":               {vendor: "GitHub Copilot", category: CategoryAIAPI, severity: "info"},
	"copilot-proxy.githubusercontent.com": {vendor: "GitHub Copilot", category: CategoryAIAPI, severity: "info"},
	"api.cohere.ai":                       {vendor: "Cohere", category: CategoryAIAPI, severity: "info"},
	"api.together.xyz":                    {vendor: "Together AI", category: CategoryAIAPI, severity: "info"},
	"api.replicate.com":                   {vendor: "Replicate", category: CategoryAIAPI, severity: "info"},
	"huggingface.co":                      {vendor: "Hugging Face", category: CategoryAIAPI, severity: "info"},

	// Cloud & developer infrastructure
	"github.com":             {vendor: "GitHub", category: CategoryCloud, severity: "info"},
	"githubusercontent.com":  {vendor: "GitHub", category: CategoryCloud, severity: "info"},
	"registry.npmjs.org":     {vendor: "npm", category: CategoryCloud, severity: "info"},
	"pypi.org":               {vendor: "PyPI", category: CategoryCloud, severity: "info"},
	"files.pythonhosted.org": {vendor: "PyPI", category: CategoryCloud, severity: "info"},
	"proxy.golang.org":       {vendor: "Go Proxy", category: CategoryCloud, severity: "info"},
	"crates.io":              {vendor: "crates.io", category: CategoryCloud, severity: "info"},
	"amazonaws.com":          {vendor: "AWS", category: CategoryCloud, severity: "info"},
	"cloudfront.net":         {vendor: "AWS CloudFront", category: CategoryCloud, severity: "info"},
	"cloudflare.com":         {vendor: "Cloudflare", category: CategoryCloud, severity: "info"},
	"fastly.net":             {vendor: "Fastly", category: CategoryCloud, severity: "info"},
	"akamaitechnologies.com": {vendor: "Akamai", category: CategoryCloud, severity: "info"},
	"akamaiedge.net":         {vendor: "Akamai", category: CategoryCloud, severity: "info"},
	"1e100.net":              {vendor: "Google", category: CategoryCloud, severity: "info"},
	"googleapis.com":         {vendor: "Google Cloud", category: CategoryCloud, severity: "info"},
	"azureedge.net":          {vendor: "Microsoft Azure", category: CategoryCloud, severity: "info"},
}

// RuleCount returns the number of curated domain-suffix rules.
func RuleCount() int {
	return len(domainRules)
}

// TelemetryDomains returns a sorted slice of all domains tagged as telemetry.
func TelemetryDomains() []string {
	out := make([]string, 0, len(domainRules))
	for d, r := range domainRules {
		if r.category == CategoryTelemetry {
			out = append(out, d)
		}
	}
	// Simple insertion/selection sort? Use standard sort without extra imports.
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		key := s[i]
		j := i - 1
		for j >= 0 && s[j] > key {
			s[j+1] = s[j]
			j--
		}
		s[j+1] = key
	}
}

// Classify inspects a hostname or IP address using label-boundary-safe suffix matching.
func Classify(hostOrIP string) Info {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostOrIP), "."))
	if host == "" {
		return Info{Category: CategoryUnknown, Vendor: "Unknown"}
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return Info{Category: CategoryLocal, Vendor: "Local Network", Severity: "info"}
		}
		return Info{Category: CategoryUnknown, Vendor: "Direct IP", Severity: "low"}
	}
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return Info{Category: CategoryLocal, Vendor: "Local Network", Severity: "info"}
	}

	// Exact match, then walk up parent DNS labels.
	cur := host
	for {
		if r, ok := domainRules[cur]; ok {
			return Info{
				Category: r.category,
				Vendor:   r.vendor,
				Rule:     cur,
				Severity: r.severity,
			}
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}

	// Deterministic keyword heuristic for obvious vendor telemetry subdomains.
	for _, kw := range []string{"telemetry.", "metrics.", "analytics.", "tracking.", "crash-report."} {
		if strings.HasPrefix(host, kw) || strings.Contains(host, "."+kw) {
			return Info{
				Category: CategoryTelemetry,
				Vendor:   "Heuristic",
				Rule:     strings.TrimSuffix(kw, "."),
				Severity: "medium",
			}
		}
	}

	return Info{Category: CategoryUnknown, Vendor: "Unknown", Severity: "info"}
}

// IsBlocked returns true if the domain is classified as telemetry.
func IsBlocked(domain string) bool {
	return Classify(domain).Category == CategoryTelemetry
}
