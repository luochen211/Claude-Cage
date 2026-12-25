package cage

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestFontsScript(t *testing.T) {
	py := findPythonForTest(t)
	cmd := exec.CommandContext(t.Context(), py, "-I", "-B", "guest-fonts.test.py")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("guest-fonts.test.py failed: %v\n%s", err, out)
	}
}

func TestGuestFontsInstallAndStartWiring(t *testing.T) {
	skipGuestScriptOnWindows(t)
	py := findPythonForTest(t)
	const target = "/usr/local/libexec/dejavu-fonts"
	const write = "sudo tee " + target + " >/dev/null <<'DEJAVU_FONTS'\n"
	const chmod = "sudo chmod 0755 " + target + "\n"
	const invoke = "sudo /usr/bin/python3 -I " + target + " || echo 'fonts: DejaVu emoji fallback not updated' >&2"

	for name, script := range map[string]string{
		"setup": DefaultConfig().SetupScript(),
		"start": DefaultConfig().StartScript(),
	} {
		if !strings.Contains(script, write) || !strings.Contains(script, chmod) {
			t.Fatalf("%s does not install %s with executable permissions", name, target)
		}
	}
	if !strings.Contains(guestStart, invoke) {
		t.Fatalf("guest-start.sh does not invoke %s before service startup", target)
	}
	if strings.Index(guestStart, invoke) > strings.Index(guestStart, "systemctl restart browser-display") {
		t.Fatal("DejaVu shadow font sync must run before browser services start")
	}

	// Execute the embedded installation step from SetupScript followed by the
	// invocation line from guest-start.sh in an isolated prefix.
	_, rest, found := strings.Cut(DefaultConfig().SetupScript(), write)
	if !found {
		t.Fatal("missing dejavu-fonts heredoc in SetupScript")
	}
	body, _, found := strings.Cut(rest, chmod)
	if !found {
		t.Fatal("missing chmod for dejavu-fonts in SetupScript")
	}

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "dejavu-fonts")
	manifestPath := filepath.Join(dir, "manifest.json")
	installAndRun := "set -euo pipefail\nsudo() { \"$@\"; }\n" +
		`tee "$TEST_HELPER" >/dev/null <<'DEJAVU_FONTS'` + "\n" +
		body +
		"chmod 0755 \"$TEST_HELPER\"\n" +
		strings.ReplaceAll(
			strings.ReplaceAll(invoke, "/usr/bin/python3", `"$TEST_PYTHON"`),
			target,
			`"$TEST_HELPER" --source-dir "$TEST_DIR/src" --shadow-dir "$TEST_DIR/shadow" --emoji-font "$TEST_DIR/emoji.ttf" --conf-path "$TEST_DIR/55.conf" --manifest-path "$TEST_MANIFEST" --no-fc-cache`,
		) + "\n"

	cmd := exec.Command("bash", "-c", installAndRun)
	cmd.Env = append(
		os.Environ(),
		"PYTHONDONTWRITEBYTECODE=1",
		"TEST_DIR="+dir,
		"TEST_HELPER="+helperPath,
		"TEST_MANIFEST="+manifestPath,
		"TEST_PYTHON="+py,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install and run dejavu-fonts: %v\n%s", err, out)
	}
	installed, err := os.ReadFile(helperPath)
	if err != nil || string(installed) != GuestFontsScript+"\n" {
		t.Fatalf("installed helper does not match embedded source: %v", err)
	}
	if info, err := os.Stat(helperPath); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("installed helper permissions=%v, want 0755 (%v)", info, err)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("dejavu-fonts did not write manifest: %v", err)
	}

	// A broken helper binary must emit a warning without aborting guest-start.sh.
	softFail := "set -euo pipefail\nsudo() { \"$@\"; }\n" +
		strings.ReplaceAll(
			strings.ReplaceAll(invoke, "/usr/bin/python3", `"$TEST_PYTHON"`),
			target,
			`"$TEST_DIR/nonexistent-helper"`,
		) + "\nprintf 'START_CONTINUED\\n'\n"
	cmdFail := exec.Command("bash", "-c", softFail)
	cmdFail.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1", "TEST_DIR="+dir, "TEST_PYTHON="+py)
	out, err := cmdFail.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "fonts: DejaVu emoji fallback not updated") || !strings.Contains(string(out), "START_CONTINUED") {
		t.Fatalf("helper failure blocked startup: err=%v out=%s", err, out)
	}
}
