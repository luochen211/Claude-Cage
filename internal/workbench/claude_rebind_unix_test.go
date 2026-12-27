//go:build !windows

package workbench

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The actual channel launch must resume the old transcript with the newly
// approved login, including conversations skipped over multiple replacements.
func TestRebindResumesOriginalClaudeTranscript(t *testing.T) {
	s, id, project := metadataFixture(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	// Run the shipped account helper against a CLI fixture, through the SSH transport.
	helper, err := filepath.Abs("../cage/claude-account.py")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(home, ".local/bin")
	if err = os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	cli := `#!/bin/sh
test "$1 $2" = "auth status" || exit 1
printf '{"configDirectory":"%s","loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty","email":"%s","orgId":"team"}' "$CLAUDE_CONFIG_DIR" "$(cat "$HOME/email")"
`
	if err = os.WriteFile(filepath.Join(bin, "claude"), []byte(cli), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(helper, filepath.Join(home, "account.py")); err != nil {
		t.Fatal(err)
	}
	mobileTestSSHRewrite(t, s, home, []string{"HOME=" + home, "PATH=/usr/bin:/bin:/usr/local/bin"}, func(command string) string {
		return strings.ReplaceAll(command, "/usr/local/libexec/claude-account", "/usr/bin/python3 ./account.py")
	})
	a := claudeAccount{ID: strings.Repeat("a", 24), ProfileID: strings.Repeat("b", 24), Email: "one@example.test", Status: "ready", Source: "managed", Label: "Work", Enabled: true}
	if err := s.saveClaudeAccounts(claudeAccountList{Accounts: []claudeAccount{a}}); err != nil {
		t.Fatal(err)
	}
	record, err := s.mobileCLI.record(s.profile, id)
	if err != nil {
		t.Fatal(err)
	}
	record.Account = claudeSelection{ID: a.ID, GuestID: a.ProfileID, Subject: a.subject()}
	record.GuestConfig = "/home/user/.local/share/workbench/claude-accounts/" + a.ProfileID + "/config"
	record.Resume = true
	if err := writePrivate(mobileRecordPath(s.profile, id), record); err != nil {
		t.Fatal(err)
	}
	for _, email := range []string{"two@example.test", "three@example.test"} {
		if err := os.WriteFile(filepath.Join(home, "email"), []byte(email), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.confirmClaudeLogin(t.Context(), a.ID); err != nil {
			t.Fatal(err)
		}
		panel, _, err := s.claudePanelView(t.Context())
		if err != nil || panel.Replacement == nil || panel.Replacement.Email != email {
			t.Fatalf("no login confirmation: %+v %v", panel, err)
		}
		if _, err := s.rebindClaudeAccount(t.Context(), claudeAccountInput{ID: a.ID, Action: "rebind", Identity: panel.Replacement.Identity}); err != nil {
			t.Fatal(err)
		}
	}
	script, resumed, err := s.prepareTerminalConversation(project, record.Account, id, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resumed.CLIID != record.CLIID || resumed.GuestConfig != record.GuestConfig || resumed.Account.GuestID != a.ProfileID || !strings.Contains(script, `"resume":"`+record.CLIID+`"`) || !strings.Contains(script, "ACCOUNT_SUBJECT="+claudeIdentityHash("three@example.test", "team")) || strings.Contains(script, a.subject()) {
		t.Fatalf("unexpected resumed session: %s", script)
	}
}

func TestRebindImportsOnlyOnOriginalDesktopLogin(t *testing.T) {
	for _, instance := range []string{"default", strings.Repeat("d", 24)} {
		t.Run(instance, func(t *testing.T) {
			s, list := usageServer(t, 1)
			a := &list.Accounts[0]
			a.Organization = "00000000-0000-0000-0000-000000000002"
			a.DesktopInstanceID = instance
			a.DesktopStatus = "ready"
			a.Status = "changed"
			old := a.subject()
			next := claudeGuestSnapshot{LoggedIn: true, Email: "new@example.test", Organization: "00000000-0000-0000-0000-000000000004"}
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			mobileTestSSHRewrite(t, s, home, []string{"HOME=" + home, "PATH=/usr/bin:/bin:/usr/local/bin"}, func(cmd string) string {
				return strings.ReplaceAll(cmd, "/run/desktop-", home+"/run/desktop-")
			})
			put := func(name, body string) {
				p := filepath.Join(home, name)
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			root, profile, run := "", ".config/Claude/", "session"
			if instance != "default" {
				base := ".local/share/desktop-profiles/" + instance + "/"
				root, profile, run = base+"home/", base+"data/", instance
			}
			sourceUser, user, cli := "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000003", "00000000-0000-0000-0000-000000000005"
			index := profile + "claude-code-sessions/"
			name := "/local_" + cli + ".json"
			put(index+sourceUser+"/"+a.Organization+name, `{"sessionId":"local_`+cli+`","cliSessionId":"`+cli+`","title":"Old title","cwd":"/work","permissionMode":"bypassPermissions"}`)
			dest := filepath.Join(home, index+user+"/"+next.Organization+name)
			cfg := ".local/share/workbench/claude-accounts/" + a.guestID() + "/config/"
			put(cfg+"projects/-work/"+cli+".jsonl", "original transcript")
			put(cfg+".claude.json", `{"oauthAccount":{"emailAddress":"`+next.Email+`","organizationUuid":"`+next.Organization+`","accountUuid":"`+user+`"}}`)
			put(root+".local/state/desktop-identities/"+old, sourceUser)
			put("run/desktop-"+run+"/account.json", `{"logged_in":true,"email":"`+next.Email+`","organization":"`+next.Organization+`"}`)
			if err := s.saveClaudeAccounts(list); err != nil {
				t.Fatal(err)
			}
			s.claudeAccounts.probe = func(context.Context, string) (claudeGuestSnapshot, error) { return next, nil }
			s.claudeAccounts.rebindLogin = func(context.Context, string, string) (claudeGuestSnapshot, error) { return next, nil }
			preview, err := s.rebindClaudeAccount(t.Context(), claudeAccountInput{Action: "preview_rebind", ID: a.ID})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.rebindClaudeAccount(t.Context(), claudeAccountInput{Action: "rebind", ID: a.ID, Identity: preview.Identity, ImportDesktopHistory: true}); err != nil {
				t.Fatal(err)
			}
			observe := func(login claudeGuestSnapshot) {
				t.Helper()
				if err := s.reconcileDesktops(t.Context(), map[string]desktopObservation{instance: {Generation: 21, Running: true, Identity: &login}}); err != nil {
					t.Fatal(err)
				}
			}
			wrong := next
			wrong.Organization = a.Organization
			observe(wrong)
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("import before matching organization")
			}
			observe(next)
			current, err := s.loadClaudeAccounts()
			if err != nil {
				t.Fatal(err)
			}
			owner := current.desktopOwner(instance)
			event := desktopObservation{Running: true, Generation: 21, Identity: &next}
			if !owner.needsHistoryReload(event) {
				t.Fatal("no reload offered for cached history")
			}
			event.Generation++
			if owner.needsHistoryReload(event) {
				t.Fatal("offered to restart a new window")
			}
			data, err := os.ReadFile(dest)
			if err != nil || !strings.Contains(string(data), "Old title") || strings.Contains(string(data), "bypass") {
				t.Fatalf("unexpected import %q %v", data, err)
			}
			if err := os.Remove(dest); err != nil {
				t.Fatal(err)
			}
			observe(next)
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("resurrected a deleted entry")
			}
		})
	}
}

// Exercise the panel token, controller and shipped cleanup script together,
// with a private HOME and no access to the user's clients or subscriptions.
func TestPrepareRebindClearsOnlySelectedLogin(t *testing.T) {
	for _, desktop := range []string{"default", strings.Repeat("d", 24)} {
		t.Run(desktop, func(t *testing.T) {
			s, list := usageServer(t, 2)
			list.Scheduling.ManualUsageOnly = true
			a := &list.Accounts[0]
			a.Name, a.Label, a.ProfileID = "work", "Work", strings.Repeat("f", 24)
			a.BrowserProfile, a.BrowserInstanceID = true, strings.Repeat("d", 24)
			a.DesktopInstanceID, a.DesktopStatus = desktop, "ready"
			list.DefaultAccount = a.ID
			if err := s.saveClaudeAccounts(list); err != nil {
				t.Fatal(err)
			}
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			put := func(name, data string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, name), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const profiles = ".local/share/desktop-profiles/"
			base := profiles + a.BrowserInstanceID + "/"
			firefox := base + "home/.mozilla/firefox/default/"
			chrome := base + "home/.config/google-chrome/Default/"
			electron := base + "data/"
			desktopHome := base + "home/"
			if desktop == "default" {
				electron = ".config/Claude/"
				desktopHome = ""
			}
			code := ".local/share/workbench/claude-accounts/" + a.ProfileID + "/config/"
			logout := []string{
				firefox + "cookies.sqlite",
				firefox + "cookies.sqlite-wal",
				firefox + "sessionstore-backups/recovery.jsonlz4",
				firefox + "storage/default/https+++accounts.google.com/ls/data.sqlite",
				chrome + "Network/Cookies",
				chrome + "Local Storage/leveldb/data",
				base + "browser-session.pending",
				base + "browser-authorization.json",
				electron + "Cookies",
				electron + "Session Storage/LOG",
				electron + "ant-did",
				electron + "fcache",
				electron + "anthropic-device-id",
				electron + "sentry/session.json",
				electron + "Crashpad/settings.dat",
				electron + "logs/main.log",
				electron + "umber-finch",
				electron + "umber-finch-3/cache.dat",
				code + ".credentials.json",
			}
			if desktop != "default" {
				logout = append(logout, base+"authorization.json")
			}
			keep := []string{firefox + "places.sqlite", firefox + "prefs.js", firefox + "storage/default/moz-extension+++id/ls/data.sqlite", chrome + "Bookmarks", chrome + "History", chrome + "Preferences", electron + "claude-code-sessions/old", electron + "claude_desktop_config.json", desktopHome + ".local/state/desktop-identities/old-owner", code + "projects/project/history.jsonl", code + "settings.json", profiles + list.Accounts[1].ID + "/data/Cookies", profiles + list.Accounts[1].ID + "/home/.local/state/desktop-identities/other-owner", ".claude/.credentials.json"}
			if desktop != "default" {
				keep = append(keep, ".local/state/desktop-identities/default-owner")
			}
			for _, name := range append(logout, keep...) {
				put(name, "unchanged")
			}
			put(code+".claude.json", `{"oauthAccount":{"emailAddress":"old"},"theme":"dark"}`)
			put(electron+"config.json", `{"oauth:tokenCache":"old","theme":"dark"}`)
			mobileTestSSHRewrite(t, s, home, []string{"HOME=" + home, "PATH=/usr/bin:/bin:/usr/local/bin"}, func(command string) string {
				if strings.Contains(command, "systemctl show --property=ActiveState") {
					return "echo inactive"
				}
				if strings.Contains(command, "systemctl stop desktop-session.service") {
					return "exit 0"
				}
				return command
			})
			stops := 0
			s.desktopAction = func(ctx context.Context, id string, account claudeAccount, action string) error {
				if action != "stop" || id != a.BrowserInstanceID {
					t.Fatalf("unexpected %s on %s", action, id)
				}
				stops++
				return nil
			}
			panel, _, err := s.claudePanelView(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			input := claudeAccountInput{ID: a.ID, Action: "prepare_rebind", Identity: panel.Accounts[1].ResetIdentity}
			if err := s.prepareClaudeRebind(t.Context(), input); err != errRebindChanged || stops != 0 {
				t.Fatalf("stale request %v, stopped %d", err, stops)
			}
			input.Identity = panel.Accounts[0].ResetIdentity
			body, _ := json.Marshal(input)
			result := request(s, "POST", "/api/claude-accounts", s.origin, string(body), true)
			if result.Code != 200 || stops != 1 {
				t.Fatalf("%d: %s (stopped %d)", result.Code, result.Body.String(), stops)
			}
			if err := s.prepareClaudeRebind(t.Context(), input); err != errRebindChanged || stops != 1 {
				t.Fatal("reused confirmation stopped the display twice")
			}
			for _, name := range logout {
				if _, err := os.Stat(filepath.Join(home, name)); !os.IsNotExist(err) {
					t.Errorf("login retained: %s", name)
				}
			}
			for _, name := range keep {
				if data, err := os.ReadFile(filepath.Join(home, name)); err != nil || string(data) != "unchanged" {
					t.Errorf("lost %s", name)
				}
			}
			for _, name := range []string{code + ".claude.json", electron + "config.json"} {
				data, err := os.ReadFile(filepath.Join(home, name))
				var settings map[string]any
				if err != nil || json.Unmarshal(data, &settings) != nil || len(settings) != 1 || settings["theme"] != "dark" {
					t.Errorf("settings or identity in %s", name)
				}
			}
			after, err := s.loadClaudeAccounts()
			if err != nil {
				t.Fatal(err)
			}
			got := after.find(a.ID)
			if got == nil || got.Status != "signed_out" || got.DesktopStatus != "signed_out" || got.Email != a.Email || got.Name != a.Name || got.ProfileID != a.ProfileID || got.DesktopInstanceID != desktop || got.BrowserInstanceID != a.BrowserInstanceID || after.DefaultAccount != a.ID {
				t.Fatal("profile changed or still scheduled")
			}
			next := claudeGuestSnapshot{LoggedIn: true, Email: "next@example.org", Organization: "new"}
			s.claudeAccounts.probe = func(_ context.Context, id string) (claudeGuestSnapshot, error) {
				if id != a.ProfileID {
					t.Errorf("wrong guest %s", id)
				}
				return next, nil
			}
			if err := s.confirmClaudeLogin(t.Context(), a.ID); err != nil {
				t.Fatal(err)
			}
			if preview := s.claudeAccounts.replacement; preview == nil || preview.Email != next.Email {
				t.Fatal("new login did not reach identity confirmation")
			}
		})
	}
}
