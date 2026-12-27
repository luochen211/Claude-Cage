package workbench

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/desktopclient"
	"github.com/Lee-xeo/Claude-Cage/internal/host"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
	"github.com/Lee-xeo/Claude-Cage/internal/storagepath"
)

const cloneMissing = "找不到这个分身，请重新打开分身列表"

func (s *Server) appClones(w http.ResponseWriter, r *http.Request) {
	if !s.localVMStorage() || !s.hasTrustedView(r) || desktopclient.RequestInitiator(r) == desktopclient.JobInitiatorAgent || s.pairedPhoneRoom(r) != nil {
		http.Error(w, "请在本机 Cage 窗口管理应用分身", http.StatusForbidden)
		return
	}
	root := storagepath.CloneRoot(s.profile)
	clones, err := storagepath.ListClones(root)
	if err != nil {
		requestError(w, err)
		return
	}
	current, _ := storagepath.ReadClone(s.profile)
	if r.Method == http.MethodGet {
		p, e := managedproxy.Load(s.profile)
		jsonReply(w, map[string]any{"clones": clones, "current": current.ID, "can_copy_proxy": e == nil && len(p.Sources) > 0})
		return
	}
	var in struct {
		Action    string `json:"action"`
		Name      string `json:"name"`
		ID        string `json:"id"`
		CopyProxy bool   `json:"copy_proxy"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var target storagepath.Clone
	switch in.Action {
	case "create":
		target, err = storagepath.NewClone(in.Name)
		if err == nil {
			err = s.createAppClone(r.Context(), root, target, in.CopyProxy)
		}
		if err != nil {
			requestError(w, err)
			return
		}
	case "open":
		index := slices.IndexFunc(clones, func(c storagepath.Clone) bool { return c.ID == in.ID && in.ID != current.ID })
		if index < 0 {
			http.Error(w, cloneMissing, http.StatusNotFound)
			return
		}
		target = clones[index]
	default:
		http.Error(w, "无效的分身操作", http.StatusBadRequest)
		return
	}
	config := filepath.Join(root, "clones", target.ID, "config.json")
	if err := launchHostCLIDesktop(config, false); err != nil {
		http.Error(w, "分身已保留，未能打开窗口。请从列表重新打开。", http.StatusConflict)
		return
	}
	jsonReply(w, target)
}

func (s *Server) createAppClone(ctx context.Context, root string, item storagepath.Clone, copyProxy bool) error {
	dir := filepath.Join(root, "clones")
	if err := host.EnsurePrivateDir(dir); err != nil {
		return err
	}
	dest := filepath.Join(dir, item.ID)
	duplicate := errors.New("此分身名称已使用，请换一个名称")
	if _, err := os.Lstat(dest); err == nil {
		return duplicate
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := cage.ValidateProfileLimaSocketPaths(dest); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dir, ".creating-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if copyProxy {
		if !s.op.TryLock() {
			return errors.New("请等待当前操作完成后再复制代理配置")
		}
		defer s.op.Unlock()
		if err := s.copyCloneProxy(stage); err != nil {
			return err
		}
	}
	if err := writePrivate(filepath.Join(stage, storagepath.CloneRecord), item); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(stage, dest); err != nil {
		if _, e := os.Lstat(dest); e == nil {
			return duplicate
		}
		return err
	}
	return nil
}

// Copy saved inputs only. The first Apply in the new window validates the
// route, chooses a free port and starts a core with its own credentials.
func (s *Server) copyCloneProxy(stage string) error {
	src, err := managedproxy.Load(s.profile)
	if err != nil {
		return err
	}
	if len(src.Sources) == 0 {
		return errors.New("当前没有可复制的代理配置")
	}
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		return err
	}
	dst, err := managedproxy.Load(stage)
	if err != nil {
		return err
	}
	dst.Sources, dst.Selected, dst.Chain, dst.RouteHops = src.Sources, src.Selected, src.Chain, src.RouteHops
	dst.ExitPolicies = src.ExitPolicies
	for i := range dst.Sources {
		dst.Sources[i].Error = ""
	}
	if err = dst.Save(stage); err != nil {
		return err
	}
	// NIC binding and proxy compatibility live with workbench preferences.
	// Start from fresh defaults so no host grants or project paths cross over.
	prefs := newPreferences()
	s.mu.Lock()
	prefs.EgressInterface = s.preferences.EgressInterface
	prefs.TLSClientHelloSplit = s.preferences.TLSClientHelloSplit
	prefs.InstallTLS12Compat = s.preferences.InstallTLS12Compat
	prefs.CLIDisableTelemetry = s.preferences.CLIDisableTelemetry
	prefs.CLIDisableErrorReporting = s.preferences.CLIDisableErrorReporting
	prefs.CLIDisableGrowthBook = s.preferences.CLIDisableGrowthBook
	prefs.CLIDisableNonessentialTraffic = s.preferences.CLIDisableNonessentialTraffic
	s.mu.Unlock()
	if err := writePrivate(filepath.Join(stage, "workbench.json"), prefs); err != nil {
		return err
	}
	next := cage.DefaultConfig()
	next.DNSURL, next.DNS, next.ExitPolicy = cfg.DNSURL, cfg.DNS, cfg.ExitPolicy
	path := filepath.Join(stage, "config.json")
	if err = cage.SaveDNSOptions(path, next.DNS); err != nil {
		return err
	}
	return writePrivate(path, next)
}
