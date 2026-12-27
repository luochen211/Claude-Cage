package workbench

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
)

func TestCLITelemetryPreferencesPersistenceAPIAndClone(t *testing.T) {
	s := testServer(t)

	// Default settings omit false telemetry flags.
	getResp := request(s, http.MethodGet, "/api/settings", s.origin, "", true)
	if getResp.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: %d %s", getResp.Code, getResp.Body.String())
	}
	for _, key := range []string{"cli_disable_telemetry", "cli_disable_error_reporting", "cli_disable_growthbook", "cli_disable_nonessential_traffic"} {
		if strings.Contains(getResp.Body.String(), key) {
			t.Fatalf("default /api/settings should omit %s: %s", key, getResp.Body.String())
		}
	}

	// Enable all 4 via proposedSettings + applyWithOptions (VM stopped).
	old, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	input := settingsView(old, s.preferences)
	input.CLIDisableTelemetry = true
	input.CLIDisableErrorReporting = true
	input.CLIDisableGrowthBook = true
	input.CLIDisableNonessentialTraffic = true
	c, p, err := proposedSettings(input, old, s.profile)
	if err != nil {
		t.Fatalf("proposedSettings: %v", err)
	}
	if !c.CLIDisableTelemetry || !c.CLIDisableErrorReporting || !c.CLIDisableGrowthBook || !c.CLIDisableNonessentialTraffic {
		t.Fatalf("proposedSettings did not propagate CLI telemetry flags to Config: %+v", c)
	}
	if err := s.applyWithOptions(savedProfile{Config: c, Preferences: p}, false, false); err != nil {
		t.Fatalf("applyWithOptions: %v", err)
	}

	// config.json stays strictly backward compatible with DisallowUnknownFields.
	rawCfg, err := os.ReadFile(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cli_disable_telemetry", "cli_disable_error_reporting", "cli_disable_growthbook", "cli_disable_nonessential_traffic"} {
		if strings.Contains(string(rawCfg), key) {
			t.Fatalf("config.json must not contain %s: %s", key, rawCfg)
		}
	}
	reloaded, err := cage.Load(s.configPath)
	if err != nil {
		t.Fatalf("cage.Load after save: %v", err)
	}
	if !reloaded.CLIDisableTelemetry || !reloaded.CLIDisableErrorReporting || !reloaded.CLIDisableGrowthBook || !reloaded.CLIDisableNonessentialTraffic {
		t.Fatalf("reloaded Config missing CLI telemetry toggles: %+v", reloaded)
	}

	// Older clients that omit the 4 fields in POST /api/settings preserve saved values.
	legacyBody, err := json.Marshal(map[string]any{
		"dns_url":          old.DNSURL,
		"timezone":         old.Timezone,
		"locale":           old.Locale,
		"browser_language": old.BrowserLanguage,
		"keyboard":         s.preferences.Keyboard,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(string(legacyBody)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	v, _, ok := s.proposedWithOptions(rec, req)
	if !ok {
		t.Fatalf("proposedWithOptions rejected legacy payload: %d %s", rec.Code, rec.Body.String())
	}
	if !v.Preferences.CLIDisableTelemetry || !v.Preferences.CLIDisableErrorReporting || !v.Preferences.CLIDisableGrowthBook || !v.Preferences.CLIDisableNonessentialTraffic {
		t.Fatalf("proposedWithOptions dropped saved CLI telemetry toggles for legacy client: %+v", v.Preferences)
	}

	// App clones copy CLI telemetry preferences along with workbench preferences.
	store, err := managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	store.Sources = []managedproxy.Source{{ID: "src-1", Name: "Source"}}
	if err := store.Save(s.profile); err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	if err := s.copyCloneProxy(stage); err != nil {
		t.Fatalf("copyCloneProxy: %v", err)
	}
	var clonedPrefs Preferences
	clonedRaw, err := os.ReadFile(filepath.Join(stage, "workbench.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(clonedRaw, &clonedPrefs); err != nil {
		t.Fatal(err)
	}
	if !clonedPrefs.CLIDisableTelemetry || !clonedPrefs.CLIDisableErrorReporting || !clonedPrefs.CLIDisableGrowthBook || !clonedPrefs.CLIDisableNonessentialTraffic {
		t.Fatalf("copyCloneProxy did not preserve CLI telemetry toggles: %+v", clonedPrefs)
	}
}

func TestLinuxAccountDesktopIncludesOptionalClaudeEnvFile(t *testing.T) {
	data, err := os.ReadFile("linux-account-desktop.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "--property=EnvironmentFile=-/etc/workbench/claude-env") {
		t.Fatal("linux-account-desktop.sh missing --property=EnvironmentFile=-/etc/workbench/claude-env")
	}
}
