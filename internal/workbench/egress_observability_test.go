package workbench

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/miekg/dns"
)

func TestProxyEgressObservabilityEndpoint(t *testing.T) {
	s := testServer(t)

	// 1. Untrusted view must receive 403 Forbidden.
	if w := configImportRequest(s, http.MethodGet, "/api/proxy/egress-observability", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("untrusted egress-observability returned %d, want 403", w.Code)
	}

	// 2. Trusted view without a running gate returns supported=false with empty domains.
	w := configImportRequest(s, http.MethodGet, "/api/proxy/egress-observability", "", true)
	if w.Code != http.StatusOK {
		t.Fatalf("trusted egress-observability returned %d: %s", w.Code, w.Body.String())
	}
	var off struct {
		Supported                bool                           `json:"supported"`
		BlockThirdPartyTelemetry bool                           `json:"block_third_party_telemetry"`
		Totals                   cage.EgressObservabilityTotals `json:"totals"`
		Domains                  []cage.EgressDomainStat        `json:"domains"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &off); err != nil {
		t.Fatal(err)
	}
	if off.Supported || off.BlockThirdPartyTelemetry || len(off.Domains) != 0 {
		t.Fatalf("unexpected offline observability payload: %+v", off)
	}

	// 3. Trusted view with a live gate returns supported=true and observed domains.
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		_ = q.Unpack(body)
		a := new(dns.Msg).SetReply(q)
		a.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
			A:   net.ParseIP("203.0.113.10"),
		}}
		out, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer doh.Close()

	cfg, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DNSURL = doh.URL
	cfg.BlockThirdPartyTelemetry = true
	gate, err := cage.NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := gate.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	status := gate.Status()
	report := cage.SafetyReport{
		Policy:        cage.SafetyPolicyVersion,
		ID:            "obs-test",
		RunID:         status.RunID,
		CheckID:       status.CheckID,
		Configuration: status.Configuration,
		CreatedAt:     time.Now(),
	}
	for _, id := range []string{"egress_policy", "proxy_transport", "dns_transport", "guest_settings", "browser_settings", "filesystem_boundary", "management_boundary", "fail_closed", "udp_policy", "ipv6_policy", "exit_consistency"} {
		report.Checks = append(report.Checks, cage.SafetyCheck{ID: id, Title: id, Critical: true, State: cage.CheckPassed, Evidence: "test", CheckedAt: report.CreatedAt})
	}
	if err := gate.Grant(report); err != nil {
		t.Fatal(err)
	}
	// Trigger a blocked telemetry DNS query (never hits upstream DoH).
	if reply, err := gate.ExchangeDNS(context.Background(), new(dns.Msg).SetQuestion("ingest.sentry.io.", dns.TypeA)); err != nil || reply.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for blocked telemetry query: reply=%v err=%v", reply, err)
	}

	instanceDir := s.instanceDir()
	if err := os.MkdirAll(instanceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stop, err := cage.StartGateControl(s.configPath, instanceDir, gate)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	w = configImportRequest(s, http.MethodGet, "/api/proxy/egress-observability", "", true)
	if w.Code != http.StatusOK {
		t.Fatalf("live egress-observability returned %d: %s", w.Code, w.Body.String())
	}
	var live struct {
		Supported                bool                           `json:"supported"`
		BlockThirdPartyTelemetry bool                           `json:"block_third_party_telemetry"`
		Totals                   cage.EgressObservabilityTotals `json:"totals"`
		Domains                  []cage.EgressDomainStat        `json:"domains"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &live); err != nil {
		t.Fatal(err)
	}
	if !live.Supported || !live.BlockThirdPartyTelemetry {
		t.Fatalf("expected supported=true and block_third_party_telemetry=true, got %+v", live)
	}
	if live.Totals.Telemetry.Blocked != 1 || len(live.Domains) != 1 || live.Domains[0].Domain != "ingest.sentry.io" {
		t.Fatalf("unexpected live observability snapshot: %+v", live)
	}

	// Ensure proposedSettings wires BlockThirdPartyTelemetry without leaking into config.json.
	in := settingsView(cfg, s.preferences)
	in.BlockThirdPartyTelemetry = true
	nextCfg, nextPrefs, err := proposedSettings(in, cfg, s.profile)
	if err != nil {
		t.Fatal(err)
	}
	if !nextCfg.BlockThirdPartyTelemetry || !nextPrefs.BlockThirdPartyTelemetry {
		t.Fatalf("proposedSettings did not preserve BlockThirdPartyTelemetry: cfg=%v prefs=%v", nextCfg.BlockThirdPartyTelemetry, nextPrefs.BlockThirdPartyTelemetry)
	}
	marshaled, err := json.Marshal(nextCfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), "block_third_party_telemetry") {
		t.Fatalf("config.json must not contain block_third_party_telemetry: %s", marshaled)
	}
}
