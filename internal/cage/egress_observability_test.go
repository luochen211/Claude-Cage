package cage

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
	"github.com/miekg/dns"
)

func TestClassifyAndProtectCoreDomains(t *testing.T) {
	coreDomains := []string{
		"anthropic.com",
		"api.anthropic.com",
		"API.ANTHROPIC.COM.",
		"console.anthropic.com",
		"auth.anthropic.com",
		"sub.api.anthropic.com",
		"claude.ai",
		"www.claude.ai",
		"claude.com",
		"app.claude.com",
		// Adversarial subdomains under protected core roots must never be blocked.
		"sentry.io.anthropic.com",
		"datadoghq.com.claude.ai",
		"ingest.sentry.io.claude.com",
	}
	for _, domain := range coreDomains {
		if got := ClassifyEgressDomain(domain); got != EgressCategoryCoreAPI {
			t.Errorf("ClassifyEgressDomain(%q) = %q, want %q", domain, got, EgressCategoryCoreAPI)
		}
		if ShouldBlockTelemetryDomain(domain) {
			t.Errorf("ShouldBlockTelemetryDomain(%q) = true, core domain must never be blocked", domain)
		}
	}

	telemetryDomains := []string{
		"datadoghq.com",
		"DATADOGHQ.COM.",
		"http-intake.logs.us5.datadoghq.com",
		"browser-intake-us5-datadoghq.com",
		"sub.browser-intake-us5-datadoghq.com",
		"browser-intake-datadoghq.com",
		"ingest.sentry.io",
		"o12345.ingest.sentry.io",
		"o12345.ingest.us.sentry.io",
		"sentry.io",
		"app.sentry.io",
	}
	for _, domain := range telemetryDomains {
		if got := ClassifyEgressDomain(domain); got != EgressCategoryTelemetry {
			t.Errorf("ClassifyEgressDomain(%q) = %q, want %q", domain, got, EgressCategoryTelemetry)
		}
		if !ShouldBlockTelemetryDomain(domain) {
			t.Errorf("ShouldBlockTelemetryDomain(%q) = false, want true", domain)
		}
	}

	otherDomains := []string{
		"github.com",
		"example.com",
		"notdatadoghq.com",
		"my-sentry.io",
		"notanthropic.com",
		"fakeclaude.ai",
	}
	for _, domain := range otherDomains {
		if got := ClassifyEgressDomain(domain); got != EgressCategoryOther {
			t.Errorf("ClassifyEgressDomain(%q) = %q, want %q", domain, got, EgressCategoryOther)
		}
		if ShouldBlockTelemetryDomain(domain) {
			t.Errorf("ShouldBlockTelemetryDomain(%q) = true, want false", domain)
		}
	}

	invalidDomains := []string{
		"",
		".",
		"..",
		"bad..example.com",
		"https://api.anthropic.com/v1/messages",
		"api.anthropic.com/path?x=1",
		"bad host.com",
		"nonascii-测试.example.com",
		strings.Repeat("a", 254),
	}
	for _, domain := range invalidDomains {
		if norm, ok := NormalizeEgressDomain(domain); ok {
			t.Errorf("NormalizeEgressDomain(%q) = (%q, true), want false", domain, norm)
		}
		if ShouldBlockTelemetryDomain(domain) {
			t.Errorf("ShouldBlockTelemetryDomain(%q) = true, want false", domain)
		}
	}
}

func TestEgressObservabilityBoundedLRUAndSorting(t *testing.T) {
	now := time.Unix(1700000000, 0)
	obs := NewEgressObservability()
	obs.now = func() time.Time { return now }

	// Synthetic and invalid domains must be ignored.
	obs.Record("localhost", false)
	obs.Record("foo.localhost", false)
	obs.Record("printer.local", false)
	obs.Record("host.internal", false)
	obs.Record("https://example.com/secret/path", false)
	if snap := obs.Snapshot(); len(snap.Domains) != 0 || snap.Totals.Allowed != 0 || snap.Totals.Blocked != 0 {
		t.Fatalf("synthetic/invalid domains were recorded: %+v", snap)
	}

	// Fill to capacity (256), then refresh domain-0 so domain-1 becomes LRU.
	for i := 0; i < EgressObservabilityMaxDomains; i++ {
		now = now.Add(time.Second)
		obs.Record(fmt.Sprintf("d-%03d.example.com", i), false)
	}
	now = now.Add(time.Second)
	obs.Record("d-000.example.com", false)

	// Insert 44 more domains; total recorded = 301, evicted = 44, retained = 256.
	for i := EgressObservabilityMaxDomains; i < EgressObservabilityMaxDomains+44; i++ {
		now = now.Add(time.Second)
		obs.Record(fmt.Sprintf("d-%03d.example.com", i), false)
	}

	snap := obs.Snapshot()
	if len(snap.Domains) != EgressObservabilityMaxDomains {
		t.Fatalf("retained domains = %d, want %d", len(snap.Domains), EgressObservabilityMaxDomains)
	}
	if snap.Totals.Evicted != 44 {
		t.Fatalf("evicted = %d, want 44", snap.Totals.Evicted)
	}
	if snap.Totals.Allowed != uint64(EgressObservabilityMaxDomains+45) {
		t.Fatalf("totals.allowed = %d, want %d", snap.Totals.Allowed, EgressObservabilityMaxDomains+45)
	}

	retained := make(map[string]EgressDomainStat, len(snap.Domains))
	for _, d := range snap.Domains {
		retained[d.Domain] = d
	}
	if _, ok := retained["d-000.example.com"]; !ok {
		t.Fatal("refreshed LRU domain d-000.example.com was evicted")
	}
	if _, ok := retained["d-001.example.com"]; ok {
		t.Fatal("oldest unrefreshed domain d-001.example.com should have been evicted")
	}
	// Verify descending last_seen_unix ordering.
	for i := 1; i < len(snap.Domains); i++ {
		if snap.Domains[i].LastSeenUnix > snap.Domains[i-1].LastSeenUnix {
			t.Fatalf("domains not sorted by recency at %d: %+v before %+v", i, snap.Domains[i-1], snap.Domains[i])
		}
	}

	// Worst-case 256 max-length (253 ASCII chars) domains must stay well under GateClient's 128 KiB limit.
	worst := NewEgressObservability()
	label60 := strings.Repeat("a", 60)
	for i := 0; i < EgressObservabilityMaxDomains; i++ {
		// 4 + 1 + 60 + 1 + 60 + 1 + 60 + 1 + 60 + 5 = 253 bytes
		name := fmt.Sprintf("h%03d.%s.%s.%s.%s.test", i, label60, label60, label60, label60)
		if len(name) != 253 {
			t.Fatalf("test domain length = %d, want 253", len(name))
		}
		worst.Record(name, false)
	}
	wire, err := json.Marshal(worst.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) >= 128<<10 {
		t.Fatalf("worst-case snapshot JSON size = %d bytes, must stay under 128 KiB", len(wire))
	}

	// Concurrent Record and Snapshot must be race-free.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 64; j++ {
				obs.Record(fmt.Sprintf("w%d-%d.example.com", worker, j), j%3 == 0)
				_ = obs.Snapshot()
			}
		}(g)
	}
	wg.Wait()
}

func mockDoHServer(t *testing.T, queries *atomic.Int32) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil {
			t.Error("invalid DNS wire request")
			return
		}
		a := new(dns.Msg)
		a.SetReply(q)
		a.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
			A:   net.ParseIP("203.0.113.9"),
		}}
		out, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestEgressDNSTelemetryBlockingAndCoreAllowlist(t *testing.T) {
	var upstreamQueries atomic.Int32
	doh := mockDoHServer(t, &upstreamQueries)
	proxyServer, _ := testProxy(t)

	cfg := DefaultConfig()
	cfg.ProxyURL = proxyServer.URL
	cfg.DNSURL = doh.URL
	cfg.BlockThirdPartyTelemetry = true

	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test complete")
	g.raw.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
		RootCAs: doh.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}
	fixtureGrant(t, g)

	// 1. Core business domains MUST pass through upstream DoH even when telemetry blocking is enabled.
	for _, domain := range []string{"api.anthropic.com.", "claude.ai.", "console.anthropic.com.", "auth.anthropic.com.", "app.claude.com."} {
		before := upstreamQueries.Load()
		reply, err := g.ExchangeDNS(context.Background(), new(dns.Msg).SetQuestion(domain, dns.TypeA))
		if err != nil || reply == nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("core domain %s failed under telemetry blocking: reply=%v err=%v", domain, reply, err)
		}
		if upstreamQueries.Load() != before+1 {
			t.Fatalf("core domain %s did not reach upstream DoH", domain)
		}
	}

	// 2. Pure third-party telemetry domains MUST return synthetic NXDOMAIN without touching upstream DoH.
	telemetryTargets := []string{
		"http-intake.logs.us5.datadoghq.com.",
		"browser-intake-us5-datadoghq.com.",
		"ingest.sentry.io.",
		"o99.ingest.us.sentry.io.",
	}
	for _, domain := range telemetryTargets {
		before := upstreamQueries.Load()
		reply, err := g.ExchangeDNS(context.Background(), new(dns.Msg).SetQuestion(domain, dns.TypeA))
		if err != nil || reply == nil {
			t.Fatalf("telemetry domain %s returned error: %v", domain, err)
		}
		if reply.Rcode != dns.RcodeNameError {
			t.Fatalf("telemetry domain %s rcode = %d, want NXDOMAIN (%d)", domain, reply.Rcode, dns.RcodeNameError)
		}
		if upstreamQueries.Load() != before {
			t.Fatalf("blocked telemetry domain %s still hit upstream DoH", domain)
		}
	}

	// 3. Synthetic local domains must return NXDOMAIN and must NOT appear in observability.
	for _, local := range []string{"localhost.", "app.localhost.", "svc.local.", "host.internal."} {
		before := upstreamQueries.Load()
		reply, err := g.ExchangeDNS(context.Background(), new(dns.Msg).SetQuestion(local, dns.TypeA))
		if err != nil || reply == nil || reply.Rcode != dns.RcodeNameError {
			t.Fatalf("local domain %s unexpected reply=%v err=%v", local, reply, err)
		}
		if upstreamQueries.Load() != before {
			t.Fatalf("local domain %s hit upstream DoH", local)
		}
	}

	// 4. Per-account /dns path must also record observability and enforce telemetry blocking.
	acctRaw, err := NewEgress(cfg)
	if err != nil {
		t.Fatal(err)
	}
	acctRaw.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
		RootCAs: doh.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}
	h := nodeHandler{
		parent:      g,
		raw:         acctRaw,
		life:        t.Context(),
		fingerprint: g.Status().Configuration,
		verify:      func(context.Context) error { return nil },
	}
	acctRaw.client.Transport.(*http.Transport).DialContext = h.dialDNS

	postAccountDNS := func(name string) *dns.Msg {
		t.Helper()
		wire, err := new(dns.Msg).SetQuestion(name, dns.TypeA).Pack()
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/dns", bytes.NewReader(wire)))
		if w.Code != http.StatusOK {
			t.Fatalf("account /dns %s status = %d body=%s", name, w.Code, w.Body.String())
		}
		ans := new(dns.Msg)
		if err := ans.Unpack(w.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		return ans
	}

	beforeAcct := upstreamQueries.Load()
	if ans := postAccountDNS("o42.ingest.sentry.io."); ans.Rcode != dns.RcodeNameError {
		t.Fatalf("account /dns telemetry rcode = %d, want NXDOMAIN", ans.Rcode)
	}
	if upstreamQueries.Load() != beforeAcct {
		t.Fatal("account /dns blocked telemetry query reached upstream DoH")
	}
	if ans := postAccountDNS("api.anthropic.com."); ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 1 {
		t.Fatalf("account /dns core domain failed: %+v", ans)
	}

	status := g.Status()
	wantBlocked := uint64(len(telemetryTargets) + 1)
	if status.Counters.TelemetryBlocked != wantBlocked {
		t.Fatalf("GateCounters.TelemetryBlocked = %d, want %d", status.Counters.TelemetryBlocked, wantBlocked)
	}
	snap := g.EgressObservability()
	if !snap.BlockThirdPartyTelemetry {
		t.Fatal("expected BlockThirdPartyTelemetry=true in snapshot")
	}
	if snap.Totals.CoreAPI.Allowed != 6 || snap.Totals.CoreAPI.Blocked != 0 {
		t.Fatalf("core_api totals = %+v, want allowed=6 blocked=0", snap.Totals.CoreAPI)
	}
	if snap.Totals.Telemetry.Blocked != wantBlocked || snap.Totals.Telemetry.Allowed != 0 {
		t.Fatalf("telemetry totals = %+v, want allowed=0 blocked=%d", snap.Totals.Telemetry, wantBlocked)
	}
	for _, d := range snap.Domains {
		if strings.HasSuffix(d.Domain, ".local") || strings.HasSuffix(d.Domain, ".internal") || d.Domain == "localhost" {
			t.Fatalf("synthetic domain leaked into observability: %+v", d)
		}
	}
}

func TestGateControlEgressObservabilityAndTelemetryPolicy(t *testing.T) {
	var upstreamQueries atomic.Int32
	doh := mockDoHServer(t, &upstreamQueries)
	proxyServer, _ := testProxy(t)

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	instanceDir := filepath.Join(dir, "instance")
	if err := os.MkdirAll(instanceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.ProxyRevision = "telemetry-policy-rev"
	proxyStore, _ := managedproxy.Load(dir)
	if err := proxyStore.Import("qa", "", []byte(`proxies: [{name: qa, type: socks5, server: 203.0.113.10, port: 1}]`), "qa", 0, ""); err != nil {
		t.Fatal(err)
	}
	proxyStore.Selected = proxyStore.Sources[0].Nodes[0].ID
	proxyStore.Revision = cfg.ProxyRevision
	proxyURL, err := url.Parse(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, err := strconv.Atoi(proxyURL.Port())
	if err != nil {
		t.Fatal(err)
	}
	proxyStore.Port = proxyPort
	if err := proxyStore.Save(dir); err != nil {
		t.Fatal(err)
	}
	cfg.ProxyURL = proxyStore.Endpoint()
	cfg.DNSURL = doh.URL
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(configPath)
	if err != nil {
		t.Fatal(err)
	}

	gate, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gate.raw.client.Transport = doh.Client().Transport
	fixtureGrant(t, gate)

	stop, err := StartGateControl(configPath, instanceDir, gate)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	client, err := OpenGateClient(instanceDir)
	if err != nil {
		t.Fatal(err)
	}

	// Default off: telemetry domain is allowed and observed.
	reply, err := gate.ExchangeDNS(context.Background(), new(dns.Msg).SetQuestion("ingest.sentry.io.", dns.TypeA))
	if err != nil || reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected telemetry allowed when switch is off: reply=%v err=%v", reply, err)
	}
	snap, err := client.EgressObservability(context.Background())
	if err != nil {
		t.Fatalf("EgressObservability: %v", err)
	}
	if snap.BlockThirdPartyTelemetry {
		t.Fatal("expected BlockThirdPartyTelemetry=false initially")
	}
	if snap.Totals.Telemetry.Allowed != 1 || snap.Totals.Telemetry.Blocked != 0 {
		t.Fatalf("unexpected initial telemetry totals: %+v", snap.Totals.Telemetry)
	}

	// Reject hot-switch if workbench.json on disk does not match requested policy.
	if _, err := client.SetTelemetryPolicy(context.Background(), true); err == nil {
		t.Fatal("expected SetTelemetryPolicy(true) to fail when workbench.json is not updated")
	}
	if gate.BlockThirdPartyTelemetry() {
		t.Fatal("gate BlockThirdPartyTelemetry mutated despite rejected hot-switch")
	}

	// Enable telemetry blocking via GateControl hot-switch once workbench.json matches.
	if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(`{"block_third_party_telemetry":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetTelemetryPolicy(context.Background(), true); err != nil {
		t.Fatalf("SetTelemetryPolicy(true): %v", err)
	}
	if _, err := os.Stat(filepath.Join(instanceDir, "cage-running.json")); err != nil {
		t.Fatalf("expected cage-running.json to be updated after SetTelemetryPolicy: %v", err)
	}
	before := upstreamQueries.Load()
	reply, err = gate.ExchangeDNS(context.Background(), new(dns.Msg).SetQuestion("ingest.sentry.io.", dns.TypeA))
	if err != nil || reply.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN after enabling telemetry policy: reply=%v err=%v", reply, err)
	}
	if upstreamQueries.Load() != before {
		t.Fatal("blocked telemetry query hit upstream after hot-switch")
	}
	snap, err = client.EgressObservability(context.Background())
	if err != nil {
		t.Fatalf("EgressObservability after hot-switch: %v", err)
	}
	if !snap.BlockThirdPartyTelemetry || snap.Totals.Telemetry.Blocked != 1 {
		t.Fatalf("unexpected snapshot after hot-switch: %+v", snap)
	}

	// Reject hot-switch if another config.json field drifted from the running gate.
	driftedCfg := cfg
	driftedCfg.Timezone = "Europe/London"
	driftedRaw, err := json.Marshal(driftedCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, driftedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(`{"block_third_party_telemetry":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetTelemetryPolicy(context.Background(), false); err == nil {
		t.Fatal("expected SetTelemetryPolicy(false) to fail when unrelated config.json field changed")
	}
	if !gate.BlockThirdPartyTelemetry() {
		t.Fatal("gate BlockThirdPartyTelemetry mutated despite unrelated config drift")
	}
}

func TestBlockThirdPartyTelemetryLoadedFromWorkbenchJSONNotConfigJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw, err := json.Marshal(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.BlockThirdPartyTelemetry {
		t.Fatal("default BlockThirdPartyTelemetry must be false")
	}
	defaultFP := loaded.Fingerprint()

	if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(`{"block_third_party_telemetry":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedEnabled, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loadedEnabled.BlockThirdPartyTelemetry {
		t.Fatal("expected BlockThirdPartyTelemetry=true from workbench.json")
	}
	if loadedEnabled.Fingerprint() == defaultFP {
		t.Fatal("expected Fingerprint to change when BlockThirdPartyTelemetry is enabled")
	}
	marshaled, err := json.Marshal(loadedEnabled)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), "block_third_party_telemetry") {
		t.Fatalf("config.json must not contain block_third_party_telemetry: %s", marshaled)
	}
}
