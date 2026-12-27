//go:build !windows

package workbench

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestCLITelemetryHotUpdateWithoutVMRestart(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	s := testServer(t)
	s.ready = true

	home := t.TempDir()
	var mu sync.Mutex
	var sshCommands []string
	mobileTestSSHRewrite(t, s, home, []string{"HOME=" + home, "PATH=/usr/bin:/bin"}, func(command string) string {
		mu.Lock()
		sshCommands = append(sshCommands, command)
		mu.Unlock()
		return ":"
	})

	// If applyWithOptions erroneously tries to stop or restart the VM, fail fast.
	s.exe = filepath.Join(home, "forbid-vm-lifecycle")
	if err := os.WriteFile(s.exe, []byte("#!/bin/sh\necho unexpected lifecycle call \"$@\" >&2\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	old, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	input := settingsView(old, s.preferences)
	input.CLIDisableTelemetry = true
	input.CLIDisableNonessentialTraffic = true
	c, p, err := proposedSettings(input, old, s.profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.applyWithOptions(savedProfile{Config: c, Preferences: p}, true, false); err != nil {
		t.Fatalf("hot enable failed: %v", err)
	}
	if !s.ready {
		t.Fatal("telemetry hot-update stopped the running environment")
	}
	mu.Lock()
	if len(sshCommands) != 1 {
		t.Fatalf("expected 1 SSH hot-update command, got %d: %v", len(sshCommands), sshCommands)
	}
	enableCmd := sshCommands[0]
	mu.Unlock()
	if !strings.Contains(enableCmd, "/etc/workbench/claude-env") ||
		!strings.Contains(enableCmd, "DISABLE_TELEMETRY=1") ||
		!strings.Contains(enableCmd, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1") {
		t.Fatalf("unexpected SSH hot-update command: %s", enableCmd)
	}

	// Disabling all toggles hot-updates /etc/workbench/claude-env back to empty without VM restart.
	old, err = loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	input = settingsView(old, s.preferences)
	input.CLIDisableTelemetry = false
	input.CLIDisableNonessentialTraffic = false
	c, p, err = proposedSettings(input, old, s.profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.applyWithOptions(savedProfile{Config: c, Preferences: p}, true, false); err != nil {
		t.Fatalf("hot disable failed: %v", err)
	}
	if !s.ready {
		t.Fatal("telemetry hot-disable stopped the running environment")
	}
	mu.Lock()
	if len(sshCommands) != 2 {
		t.Fatalf("expected 2 SSH hot-update commands, got %d", len(sshCommands))
	}
	disableCmd := sshCommands[1]
	mu.Unlock()
	if !strings.Contains(disableCmd, "/etc/workbench/claude-env") ||
		strings.Contains(disableCmd, "DISABLE_TELEMETRY=1") ||
		strings.Contains(disableCmd, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1") {
		t.Fatalf("unexpected SSH hot-disable command: %s", disableCmd)
	}
}
