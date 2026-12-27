package managedproxy

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestRuntimeTelemetryBlockRules(t *testing.T) {
	var s Store
	s.Version = 1
	s.Port = 17896
	s.Auth = Token()
	if err := s.Import("test", "", []byte("proxies:\n  - {name: exit, type: http, server: 192.0.2.10, port: 8080}\n"), "", 0, ""); err != nil {
		t.Fatal(err)
	}
	s.Selected = s.Sources[0].Nodes[0].ID

	// Default off: no telemetry REJECT rules, first rule is IN-USER,cage,CAGE.
	rawOff, err := s.Runtime(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var cfgOff struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(rawOff, &cfgOff); err != nil {
		t.Fatal(err)
	}
	if len(cfgOff.Rules) == 0 || cfgOff.Rules[0] != "IN-USER,cage,"+Group {
		t.Fatalf("default rules[0] = %v, want IN-USER,cage,%s", cfgOff.Rules, Group)
	}
	for _, rule := range cfgOff.Rules {
		if strings.HasPrefix(rule, "DOMAIN-SUFFIX,") {
			t.Fatalf("unexpected telemetry rule when disabled: %s", rule)
		}
	}

	// Enabled: exact third-party telemetry DOMAIN-SUFFIX,...,REJECT rules precede IN-USER,cage,CAGE.
	s.BlockThirdPartyTelemetry = true
	rawOn, err := s.Runtime(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var cfgOn map[string]any
	if err := yaml.Unmarshal(rawOn, &cfgOn); err != nil {
		t.Fatal(err)
	}
	if _, hasSniffer := cfgOn["sniffer"]; hasSniffer {
		t.Fatal("telemetry blocking must not enable sniffer/override-destination or MITM")
	}
	var parsedOn struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(rawOn, &parsedOn); err != nil {
		t.Fatal(err)
	}
	cageIdx := slices.Index(parsedOn.Rules, "IN-USER,cage,"+Group)
	if cageIdx <= 0 {
		t.Fatalf("expected telemetry rules before IN-USER,cage,%s, got rules=%v", Group, parsedOn.Rules)
	}
	prefix := parsedOn.Rules[:cageIdx]
	for _, wantSuffix := range []string{"datadoghq.com", "browser-intake-us5-datadoghq.com", "sentry.io"} {
		wantRule := "DOMAIN-SUFFIX," + wantSuffix + ",REJECT"
		if !slices.Contains(prefix, wantRule) {
			t.Errorf("missing expected rule %q before IN-USER,cage,%s; got %v", wantRule, Group, prefix)
		}
	}
	for _, rule := range parsedOn.Rules {
		lower := strings.ToLower(rule)
		for _, protected := range []string{"anthropic.com", "claude.ai", "claude.com"} {
			if strings.Contains(lower, protected) {
				t.Fatalf("protected domain %q must never appear in Mihomo rules: %s", protected, rule)
			}
		}
	}
}
