package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/desktopclient"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
	"github.com/Lee-xeo/Claude-Cage/internal/storagepath"
)

func TestAppCloneIndependentFirstRun(t *testing.T) {
	// Actual Lima socket limits apply to newly created profiles, including tests.
	parent := ""
	if runtime.GOOS == "darwin" {
		parent = "/tmp"
	} else if runtime.GOOS == "windows" {
		parent, _ = os.UserHomeDir()
	}
	dir, err := os.MkdirTemp(parent, "c-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "p")
	s := testServer(t)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if err := os.CopyFS(root, os.DirFS(s.profile)); err != nil {
		t.Fatal(err)
	}
	s.profile = root
	s.preferences.EgressInterface = "test-interface"
	s.preferences.TLSClientHelloSplit = true
	s.preferences.BlockThirdPartyTelemetry = true
	s.preferences.InstallTLS12Compat = true
	s.preferences.HostTools = true
	s.preferences.Workspace = root
	s.configPath = filepath.Join(root, "config.json")
	for _, name := range []string{"account.json", "workbench.json", "initialization.json", "projects.json", "plugins.json", "proxy/config.yaml"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("private"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	src, err := managedproxy.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	src.Sources[0].URL = "https://example.com/secret"
	src.Sources[0].Nodes[0].Config["password"] = "private"
	src.AutoPort = false
	if err := src.Save(root); err != nil {
		t.Fatal(err)
	}
	get := func(trusted bool) (int, string) {
		w := configImportRequest(s, http.MethodGet, "/api/app-clones", "", trusted)
		return w.Code, w.Body.String()
	}
	if status, _ := get(false); status != 403 {
		t.Fatal("untrusted list", status)
	}
	for _, body := range []string{`{"action":"open","id":"../"}`, `{"action":"create","name":"a","copy_proxy":true}`} {
		if w := configImportRequest(s, "POST", "/api/app-clones", body, false); w.Code != 403 {
			t.Fatal("untrusted request", w.Code)
		}
	}
	for _, copyProxy := range []bool{false, true} {
		name := "空白"
		if copyProxy {
			name = "Network"
		}
		item, err := storagepath.NewClone(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.createAppClone(context.Background(), root, item, copyProxy); err != nil {
			t.Fatal(err)
		}
		child := filepath.Join(root, "clones", item.ID)
		if storagepath.CloneRoot(child) != root {
			t.Fatal("missing clone registration")
		}
		if err := cage.ValidateProfileLimaSocketPaths(child); err != nil {
			t.Fatal(err)
		}
		if cage.EnvironmentDir(child) == cage.EnvironmentDir(root) || storagepath.Overlap(cage.EnvironmentDir(child), root) {
			t.Fatal("downloads overlap")
		}
		for _, profile := range []string{root, child} {
			if err := os.MkdirAll(cage.EnvironmentDir(profile), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := desktopclient.ValidateWorkspace(cage.EnvironmentDir(child), child); err != nil {
			t.Fatal("own transfers blocked", err)
		}
		if _, err := desktopclient.ValidateWorkspace(cage.EnvironmentDir(root), child); err == nil {
			t.Fatal("clone can share original downloads")
		}
		if _, err := desktopclient.ValidateWorkspace(cage.EnvironmentDir(child), root); err == nil {
			t.Fatal("original can share clone downloads")
		}
		if _, err := desktopclient.ValidateWorkspace(filepath.Join(root, "proxy"), child); err == nil {
			t.Fatal("clone could share original profile")
		}
		for _, name := range []string{"account.json", "initialization.json", "projects.json", "plugins.json", "proxy/config.yaml", "state", "desktop-entry"} {
			if _, err := os.Stat(filepath.Join(child, name)); !os.IsNotExist(err) {
				t.Fatalf("inherited %s", name)
			}
		}
		p, err := managedproxy.Load(child)
		if err != nil || p.Auth == src.Auth || !p.AutoPort || p.Revision != "" {
			t.Fatal("clone reused a runtime endpoint", err)
		}
		prefs, readErr := os.ReadFile(filepath.Join(child, "workbench.json"))
		if !copyProxy {
			if !os.IsNotExist(readErr) {
				t.Fatal("inherited preferences without opt-in")
			}
			if p.Count() != 0 {
				t.Fatal("copied proxy without opt-in")
			}
			continue
		}
		var saved Preferences
		if readErr != nil || json.Unmarshal(prefs, &saved) != nil || saved.EgressInterface != "test-interface" || !saved.TLSClientHelloSplit || !saved.BlockThirdPartyTelemetry || !saved.InstallTLS12Compat || saved.Workspace != "" || saved.HostTools || saved.HostPluginsOff != desktopclient.HostCommandsPlugin || !saved.AutoLanguage {
			t.Fatal("wrong proxy settings or inherited permissions")
		}
		cfg, err := cage.Load(filepath.Join(child, "config.json"))
		if err != nil || cfg.RequireManagedProxy(child) == nil {
			t.Fatal("clone must confirm the route before use", err)
		}
		if p.Selected != src.Selected || p.Sources[0].URL != src.Sources[0].URL || p.Sources[0].Nodes[0].Config["password"] != "private" {
			t.Fatal("lost route or credentials")
		}
		p.Sources = nil
		if err := p.Save(child); err != nil {
			t.Fatal(err)
		}
		if original, err := managedproxy.Load(root); err != nil || original.Count() != 1 {
			t.Fatal("source modified", err)
		}
		same, _ := storagepath.NewClone(" network ")
		if err := s.createAppClone(context.Background(), root, same, true); err == nil {
			t.Fatal("duplicate replaced saved clone")
		}
		if saved, _ := managedproxy.Load(child); saved.Count() != 0 {
			t.Fatal("saved changes lost")
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	pending, _ := storagepath.NewClone("cancelled")
	if err := s.createAppClone(canceled, root, pending, true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if list, err := os.ReadDir(filepath.Join(root, "clones")); err != nil || len(list) != 2 {
		t.Fatal("partial profile left behind", err)
	}
	if code, body := get(true); code != 200 || !strings.Contains(body, "Network") || strings.Contains(body, "secret") || strings.Contains(body, root) {
		t.Fatal("invalid clone list", code, body)
	}
	if w := configImportRequest(s, "POST", "/api/app-clones", `{"action":"open","id":"../"}`, true); w.Code != 404 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestAppCloneDefaultProfileMounts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := filepath.Join(home, ".claude-cage")
	var profiles []string
	for _, name := range []string{"first", "second"} {
		item, err := storagepath.NewClone(name)
		if err != nil {
			t.Fatal(err)
		}
		child := filepath.Join(root, "clones", item.ID)
		if err := os.MkdirAll(child, 0700); err != nil {
			t.Fatal(err)
		}
		if err := writePrivate(filepath.Join(child, storagepath.CloneRecord), item); err != nil {
			t.Fatal(err)
		}
		profiles = append(profiles, child)
	}
	moved := filepath.Join(home, "moved")
	record := storagepath.Record{Directory: moved, ID: strings.Repeat("a", 32)}
	if err := writePrivate(filepath.Join(profiles[0], storagepath.LocationFile), record); err != nil {
		t.Fatal(err)
	}
	for target, allowed := range map[string]bool{moved: false, cage.EnvironmentDir(profiles[0]): false, cage.EnvironmentDir(profiles[1]): true} {
		if err := os.MkdirAll(target, 0700); err != nil {
			t.Fatal(err)
		}
		_, err := desktopclient.ValidateWorkspace(target, profiles[1])
		if (err == nil) != allowed {
			t.Fatalf("unexpected sharing decision for %s: %v", target, err)
		}
	}
}
