package cage

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestCLITelemetryLoadedFromWorkbenchPreferencesAndExcludedFromConfigJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	base := DefaultConfig()
	raw, err := json.Marshal(base)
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
	if loaded.CLIDisableTelemetry || loaded.CLIDisableErrorReporting || loaded.CLIDisableGrowthBook || loaded.CLIDisableNonessentialTraffic {
		t.Fatalf("default CLI telemetry preferences should all be false: %+v", loaded)
	}
	if got := loaded.ClaudeEnvContent(); got != "" {
		t.Fatalf("default ClaudeEnvContent=%q, want empty", got)
	}
	defaultFP := loaded.Fingerprint()

	prefsJSON := `{
  "cli_disable_telemetry": true,
  "cli_disable_error_reporting": true,
  "cli_disable_growthbook": true,
  "cli_disable_nonessential_traffic": true
}`
	if err := os.WriteFile(filepath.Join(dir, "workbench.json"), []byte(prefsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedEnabled, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loadedEnabled.CLIDisableTelemetry || !loadedEnabled.CLIDisableErrorReporting || !loadedEnabled.CLIDisableGrowthBook || !loadedEnabled.CLIDisableNonessentialTraffic {
		t.Fatalf("expected all 4 CLI telemetry toggles loaded from workbench.json: %+v", loadedEnabled)
	}
	if loadedEnabled.Fingerprint() != defaultFP {
		t.Fatal("hot-updatable CLI telemetry toggles must not change VM Fingerprint")
	}

	// Ensure marshaling Config never emits cli_disable_* into config.json.
	marshaled, err := json.Marshal(loadedEnabled)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"cli_disable_telemetry", "cli_disable_error_reporting", "cli_disable_growthbook", "cli_disable_nonessential_traffic"} {
		if strings.Contains(string(marshaled), forbidden) {
			t.Fatalf("config.json must not contain %s: %s", forbidden, marshaled)
		}
	}

	wantContent := "DISABLE_TELEMETRY=1\nDISABLE_ERROR_REPORTING=1\nDISABLE_GROWTHBOOK=1\nCLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\n"
	if got := loadedEnabled.ClaudeEnvContent(); got != wantContent {
		t.Fatalf("ClaudeEnvContent=%q, want %q", got, wantContent)
	}
	envScript := loadedEnabled.EnvironmentScript()
	if !strings.Contains(envScript, "/etc/workbench/claude-env") {
		t.Fatalf("EnvironmentScript missing /etc/workbench/claude-env: %s", envScript)
	}
	for _, line := range []string{"DISABLE_TELEMETRY=1", "DISABLE_ERROR_REPORTING=1", "DISABLE_GROWTHBOOK=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"} {
		if !strings.Contains(envScript, line) {
			t.Fatalf("EnvironmentScript missing %q", line)
		}
	}
}

func TestClaudeEnvUpdateScriptWritesAndClearsAtomically(t *testing.T) {
	skipGuestScriptOnWindows(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash unavailable")
	}
	dir := t.TempDir()
	etcDir := filepath.Join(dir, "workbench")
	target := filepath.Join(etcDir, "claude-env")

	runUpdate := func(c Config) string {
		t.Helper()
		script := strings.ReplaceAll(c.ClaudeEnvUpdateScript(), "/etc/workbench", etcDir)
		script = strings.ReplaceAll(script, "sudo ", "")
		cmd := exec.Command("bash", "-c", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ClaudeEnvUpdateScript failed: %v\n%s", err, out)
		}
		data, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("read %s: %v", target, err)
		}
		return string(data)
	}

	enabled := DefaultConfig()
	enabled.CLIDisableTelemetry = true
	enabled.CLIDisableNonessentialTraffic = true
	got := runUpdate(enabled)
	want := "DISABLE_TELEMETRY=1\nCLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\n"
	if got != want {
		t.Fatalf("enabled claude-env=%q, want %q", got, want)
	}
	if strings.Contains(strings.ToUpper(got), "CAGE_") {
		t.Fatalf("claude-env leaked CAGE_ marker: %q", got)
	}

	// Clearing all switches leaves an empty file without stale keys.
	cleared := runUpdate(DefaultConfig())
	if cleared != "" {
		t.Fatalf("cleared claude-env=%q, want empty", cleared)
	}
}

func TestGuestShellProfileExportsWhitelistedClaudeEnvOnly(t *testing.T) {
	skipGuestScriptOnWindows(t)
	_, profile, ok := strings.Cut(guestServices, "sudo tee /etc/profile.d/workbench.sh >/dev/null <<'SCRIPT'\n")
	if !ok {
		t.Fatal("missing shell profile")
	}
	profile, _, _ = strings.Cut(profile, "\nSCRIPT\n")
	if !strings.Contains(profile, "/etc/workbench/claude-env") {
		t.Fatal("workbench.sh does not read /etc/workbench/claude-env")
	}

	dir := t.TempDir()
	environment := filepath.Join(dir, "environment")
	if err := os.WriteFile(environment, []byte("TZ=Etc/UTC\nLANG=en_US.UTF-8\nLC_ALL=en_US.UTF-8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeEnv := filepath.Join(dir, "claude-env")
	raw := strings.Join([]string{
		"DISABLE_TELEMETRY=1",
		"DISABLE_ERROR_REPORTING=1",
		"DISABLE_GROWTHBOOK=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"CAGE_LEAK=1",
		"ANTHROPIC_BASE_URL=https://evil.invalid",
		"HTTP_PROXY=http://127.0.0.1:9",
		"CLAUDE_CONFIG_DIR=/tmp/untrusted",
		"UNEXPECTED_KEY=1",
	}, "\n")
	if err := os.WriteFile(claudeEnv, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "profile.sh")
	rewritten := strings.ReplaceAll(profile, "/etc/workbench/environment", environment)
	rewritten = strings.ReplaceAll(rewritten, "/etc/workbench/claude-env", claudeEnv)
	if err := os.WriteFile(file, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, shell := range []string{"sh", "bash", "zsh"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		t.Run(shell, func(t *testing.T) {
			cmd := exec.Command(shell, "-c", `. "$1"; env`, shell, file)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			got := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				key, value, _ := strings.Cut(line, "=")
				got[key] = value
			}
			for _, key := range []string{
				"DISABLE_TELEMETRY",
				"DISABLE_ERROR_REPORTING",
				"DISABLE_GROWTHBOOK",
				"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
			} {
				if got[key] != "1" {
					t.Errorf("%s=%q, want 1", key, got[key])
				}
			}
			var disallowed []string
			for _, key := range []string{"CAGE_LEAK", "ANTHROPIC_BASE_URL", "HTTP_PROXY", "CLAUDE_CONFIG_DIR", "UNEXPECTED_KEY", "env_key", "env_value"} {
				if _, exists := got[key]; exists {
					disallowed = append(disallowed, key)
				}
			}
			sort.Strings(disallowed)
			if len(disallowed) > 0 {
				t.Errorf("disallowed variables exported: %v", disallowed)
			}
		})
	}
}

func TestDesktopUnitIncludesOptionalClaudeEnvFile(t *testing.T) {
	if !strings.Contains(ClaudeDesktopProvisionScript(), "EnvironmentFile=-/etc/workbench/claude-env") {
		t.Fatal("desktop-session.service missing EnvironmentFile=-/etc/workbench/claude-env")
	}
}
