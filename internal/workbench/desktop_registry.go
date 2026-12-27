package workbench

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"al.essio.dev/pkg/shellescape"
)

//go:embed desktop-inspection.py
var desktopInspection string

type desktopObservation struct {
	Generation  int                  `json:"generation,omitempty"`
	Running     bool                 `json:"running"`
	Identity    *claudeGuestSnapshot `json:"identity"`
	BrowserOnly bool                 `json:"browser_only,omitempty"`
}

func validDesktopInstance(id string) bool { return id == "default" || validClaudeID(id) }

func (list claudeAccountList) validateDesktopBindings() error {
	used := map[string]bool{}
	if id := list.UnboundBrowser; id != "" {
		if !validClaudeID(id) || list.find(id) != nil || id == list.PendingDesktop || id == list.PendingLogin {
			return errors.New("未绑定的浏览器记录无效")
		}
		used[id] = true
	}
	if list.PendingDesktop != "" {
		if !validClaudeID(list.PendingDesktop) {
			return errors.New("待登录 Desktop 记录无效")
		}
		used[list.PendingDesktop] = true
	}
	for _, a := range list.Accounts {
		if id := a.BrowserInstanceID; id != "" && id != a.DesktopInstanceID {
			if used[id] || !validClaudeID(id) {
				return errors.New("多个账号引用了同一个浏览器或实例标识无效")
			}
			used[id] = true
		}
		if id := a.DesktopInstanceID; id != "" {
			if used[id] || !validDesktopInstance(id) {
				return errors.New("多个账号引用了同一个 Desktop 或实例标识无效")
			}
			used[id] = true
		}
	}
	for id, target := range list.DesktopRedirects {
		if !validDesktopInstance(id) || !validDesktopInstance(target) || id == target || used[id] {
			return errors.New("Desktop 实例归属记录无效")
		}
	}
	for id, label := range list.DesktopLabels {
		if !validDesktopInstance(id) || strings.TrimSpace(label) != label || !validDesktopLabel(label) {
			return errors.New("Desktop 名称记录无效")
		}
	}
	if d := list.RestoredDefault; d != nil && (!list.hasDefaultDesktop() || used["default"] || (d.AccountID != "" && list.find(d.AccountID) == nil)) {
		return errors.New("已恢复的默认 Desktop 记录无效")
	}
	if list.DefaultDesktopRemoved {
		if used["default"] || list.DesktopLabels["default"] != "" || list.DesktopRedirects["default"] != "" {
			return errors.New("已删除的默认 Desktop 记录无效")
		}
	}
	return nil
}

func (list *claudeAccountList) hasDefaultDesktop() bool {
	return !list.DefaultDesktopRemoved && list.DesktopRedirects["default"] == ""
}

// A record that cannot be read leaves the decision to the start job, which
// reports the read error itself.
func (s *Server) hasDefaultDesktop() bool {
	m := &s.claudeAccounts
	m.mu.Lock()
	list, err := s.loadClaudeAccounts()
	m.mu.Unlock()
	return err != nil || list.hasDefaultDesktop()
}

func (list *claudeAccountList) hasDesktop(id string) bool {
	if id == "default" {
		return list.hasDefaultDesktop()
	}
	return validClaudeID(id) && (list.desktopOwner(id) != nil || list.PendingDesktop == id)
}

func (list *claudeAccountList) desktopCount() int {
	count := 0
	if list.hasDefaultDesktop() {
		count++
	}
	for _, a := range list.Accounts {
		if a.DesktopInstanceID != "" && a.DesktopInstanceID != "default" {
			count++
		}
	}
	if list.PendingDesktop != "" {
		count++
	}
	return count
}

func (list *claudeAccountList) desktopOwner(id string) *claudeAccount {
	for i := range list.Accounts {
		if list.Accounts[i].DesktopInstanceID == id {
			return &list.Accounts[i]
		}
	}
	return nil
}

// Browser and Desktop may use the same display, but have independent registrations.
func (list *claudeAccountList) displayOwner(id string) *claudeAccount {
	// There is no Claude identity to schedule or show in account management.
	if id != "" && id == list.UnboundBrowser {
		return &claudeAccount{BrowserProfile: true, BrowserInstanceID: id, Label: "浏览器"}
	}
	if owner := list.desktopOwner(id); owner != nil {
		return owner
	}
	for i := range list.Accounts {
		if list.Accounts[i].BrowserInstanceID == id {
			return &list.Accounts[i]
		}
	}
	return nil
}

func (list *claudeAccountList) desktopEntry(id string) desktopEntry {
	var entry desktopEntry
	if a := list.displayOwner(id); a != nil {
		entry = desktopEntry{
			ID: id, AccountID: a.ID, Number: a.Number, Label: a.Label,

			BrowserProfile:    a.hasBrowser() && a.BrowserInstanceID == id,
			BrowserStandalone: a.BrowserInstanceID == id && a.DesktopInstanceID != id,
			AccountBound:      a.Email != "",
		}
		if entry.BrowserProfile {
			entry.BrowserLabel = a.BrowserLabel
			if entry.BrowserLabel == "" {
				entry.BrowserLabel = a.Label
			}
		}
	} else {
		label := "待登录 Desktop"
		if id == "default" {
			label = "默认 Desktop"
		}
		entry = desktopEntry{ID: id, Label: label}
	}
	if custom := list.DesktopLabels[id]; custom != "" {
		entry.Label = custom
	}
	return entry
}

func (list *claudeAccountList) renameDesktop(id, raw string) (desktopEntry, error) {
	label := strings.TrimSpace(raw)
	if !validDesktopLabel(label) {
		return desktopEntry{}, errors.New("Desktop 名称需要 1 至 100 个字符，不能含控制字符")
	}
	if !validDesktopInstance(id) || list.DesktopRedirects[id] != "" || !list.hasDesktop(id) {
		return desktopEntry{}, os.ErrNotExist
	}
	if list.DesktopLabels == nil {
		list.DesktopLabels = map[string]string{}
	}
	list.DesktopLabels[id] = label
	return list.desktopEntry(id), nil
}

func (list *claudeAccountList) deleteDesktop(id string) bool {
	if !list.hasDesktop(id) || list.desktopCount() <= 1 {
		return false
	}
	if a := list.desktopOwner(id); a != nil && a.Rebind != nil {
		a.Rebind.clearDesktop()
	}
	if id == "default" {
		list.DefaultDesktopRemoved = true
		list.RestoredDefault = nil
		if owner := list.desktopOwner("default"); owner != nil {
			owner.DesktopInstanceID = ""
			owner.DesktopStatus = ""
		}
		delete(list.DesktopLabels, "default")
		for old, target := range list.DesktopRedirects {
			if old == "default" || target == "default" {
				delete(list.DesktopRedirects, old)
			}
		}
		return true
	}
	if list.PendingDesktop == id {
		list.PendingDesktop = ""
	}
	if owner := list.desktopOwner(id); owner != nil {
		owner.DesktopInstanceID = ""
		owner.DesktopStatus = ""
		if owner.BrowserProfile {
			owner.DesktopRemoved = true
			owner.BrowserInstanceID = id
		}
	}
	if list.DesktopRedirects["default"] == id {
		list.DefaultDesktopRemoved = true
	}
	delete(list.DesktopLabels, id)
	for old, target := range list.DesktopRedirects {
		if old == id || target == id {
			delete(list.DesktopRedirects, old)
		}
	}
	return true
}

func (list *claudeAccountList) createDesktop(account string) (desktopEntry, error) {
	if account == "" {
		if list.PendingDesktop == "" {
			list.PendingDesktop = randomToken()[:24]
		}
		return list.desktopEntry(list.PendingDesktop), nil
	}
	a := list.find(account)
	if a == nil {
		return desktopEntry{}, errors.New("未找到所属账号")
	}
	if a.DesktopInstanceID == "" {
		id := a.ID
		if a.BrowserProfile {
			id = a.BrowserInstanceID
		} else if list.displayOwner(id) != nil || list.DesktopRedirects[id] != "" || id == list.PendingDesktop {
			id = randomToken()[:24]
		}
		a.DesktopInstanceID = id
		a.DesktopRemoved = false
	}
	return list.desktopEntry(a.DesktopInstanceID), nil
}

// Only the host workbench explicitly recreates the legacy desktop. Paired
// phones continue to attach to the default display, never to an account pane.
func (s *Server) restoreDefaultDesktop(w http.ResponseWriter, r *http.Request) {
	if !s.hasTrustedView(r) {
		http.Error(w, "请从本机工作台恢复默认 Desktop", http.StatusForbidden)
		return
	}
	var input struct {
		Confirm bool `json:"confirm"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if !input.Confirm {
		http.Error(w, "请确认恢复默认 Desktop", http.StatusBadRequest)
		return
	}
	if !s.accountDesktopsSupported() {
		http.Error(w, "此环境尚未支持独立 Desktop", http.StatusNotImplemented)
		return
	}
	if !s.vmRunning() {
		http.Error(w, "请先启动环境", http.StatusConflict)
		return
	}
	if !s.op.TryLock() {
		http.Error(w, "另一个操作仍在进行，请稍候", http.StatusConflict)
		return
	}
	defer s.op.Unlock()
	m := &s.claudeAccounts
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := s.loadClaudeAccounts()
	if err != nil {
		requestError(w, err)
		return
	}
	if !list.hasDefaultDesktop() {
		if err := s.changeAccountDesktop(s.operationContext(), "default", claudeAccount{}, "restore-default"); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		list.DefaultDesktopRemoved = false
		list.RestoredDefault = &restoredDefaultDesktop{}
		delete(list.DesktopRedirects, "default")
		if err := s.saveClaudeAccounts(list); err != nil {
			requestError(w, err)
			return
		}
		s.desktopStatus.invalidate()
	}
	jsonReply(w, list.desktopEntry("default"))
}

func (s *Server) newAccountDesktop(w http.ResponseWriter, r *http.Request) {
	var input struct {
		AccountID string `json:"account_id"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if !s.accountDesktopsSupported() {
		http.Error(w, "此环境尚未支持独立 Desktop", 501)
		return
	}
	s.op.Lock()
	defer s.op.Unlock()
	m := &s.claudeAccounts
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := s.loadClaudeAccounts()
	if err != nil {
		requestError(w, err)
		return
	}
	entry, err := list.createDesktop(input.AccountID)
	if err == nil {
		err = s.saveClaudeAccounts(list)
	}
	if err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, entry)
}

func (s *Server) updateAccountDesktopMetadata(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validDesktopInstance(id) {
		http.NotFound(w, r)
		return
	}
	var input struct {
		Label   *string `json:"label"`
		Browser bool    `json:"browser"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.Label == nil {
		http.Error(w, "请填写 Desktop 名称", http.StatusBadRequest)
		return
	}
	if !s.accountDesktopsSupported() {
		http.Error(w, "此环境尚未支持独立 Desktop", http.StatusNotImplemented)
		return
	}
	if !s.op.TryLock() {
		http.Error(w, "另一个操作仍在进行，请稍候", http.StatusConflict)
		return
	}
	defer s.op.Unlock()
	m := &s.claudeAccounts
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := s.loadClaudeAccounts()
	if err != nil {
		requestError(w, err)
		return
	}
	var entry desktopEntry
	if input.Browser {
		owner := list.displayOwner(id)
		if owner == nil || owner.ID == "" || owner.BrowserInstanceID != id || owner.BrowserRemoved {
			http.NotFound(w, r)
			return
		}
		label := strings.TrimSpace(*input.Label)
		if !validClaudeLabel(label) {
			http.Error(w, "请填写浏览器名称，最多 64 个字符，不能含控制字符", http.StatusBadRequest)
			return
		}
		owner.BrowserLabel = label
		entry = list.desktopEntry(id)
	} else {
		entry, err = list.renameDesktop(id, *input.Label)
	}
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.saveClaudeAccounts(list); err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, entry)
}

func (s *Server) deleteAccountDesktop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validDesktopInstance(id) {
		http.NotFound(w, r)
		return
	}
	if !s.accountDesktopsSupported() {
		http.Error(w, "此环境尚未支持独立 Desktop", http.StatusNotImplemented)
		return
	}
	if !s.vmRunning() {
		http.Error(w, "请先启动环境", http.StatusConflict)
		return
	}
	if !s.op.TryLock() {
		http.Error(w, "另一个操作仍在进行，请稍候", http.StatusConflict)
		return
	}
	defer s.op.Unlock()
	m := &s.claudeAccounts
	m.mu.Lock()
	list, err := s.loadClaudeAccounts()
	exists := err == nil && list.hasDesktop(id)
	var owner claudeAccount
	if a := list.desktopOwner(id); a != nil && a.BrowserInstanceID == id {
		owner = *a
	}
	remaining := 0
	if err == nil {
		remaining = list.desktopCount()
	}
	m.mu.Unlock()
	if err != nil {
		requestError(w, err)
		return
	}
	if !exists {
		http.NotFound(w, r)
		return
	}
	if remaining <= 1 {
		http.Error(w, "至少保留一个 Desktop 实例，不能删除最后一个", http.StatusBadRequest)
		return
	}
	if err := s.changeAccountDesktop(s.operationContext(), id, owner, "delete"); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	m.mu.Lock()
	list, err = s.loadClaudeAccounts()
	deleted := false
	if err == nil {
		deleted = list.deleteDesktop(id)
		if deleted {
			err = s.saveClaudeAccounts(list)
		}
	}
	m.mu.Unlock()
	if err != nil {
		requestError(w, err)
		return
	}
	if !deleted {
		http.Error(w, "至少保留一个 Desktop 实例，不能删除最后一个", http.StatusBadRequest)
		return
	}
	if id == "default" {
		s.desktopStatus.invalidate()
	}
	jsonReply(w, map[string]bool{"ok": true})
}

// Older named account browsers already have a reserved display and Code
// directory. Only link their Desktop registration, never move profile data.
// For accounts without a browser, require an existing Desktop directory.
func (list *claudeAccountList) migrateDesktopInstances(observed map[string]desktopObservation) bool {
	changed := false
	for i := range list.Accounts {
		a := &list.Accounts[i]
		if a.DesktopInstanceID != "" || a.DesktopRemoved {
			continue
		}
		if len(list.Accounts) >= 2 && a.hasBrowser() && (a.Email != "" || a.Label != pendingBrowserLabel) {
			a.DesktopInstanceID = a.BrowserInstanceID
			changed = true
			continue
		}
		_, exists := observed[a.ID]
		if exists && !a.BrowserProfile && list.displayOwner(a.ID) == nil && a.ID != list.PendingDesktop && list.DesktopRedirects[a.ID] == "" {
			a.DesktopInstanceID = a.ID
			changed = true
		}
	}
	return changed
}

// Reconcile only a native client's completed identity observation. A missing
// observation, failed callback, navigation or unavailable guest proves nothing.
func (list *claudeAccountList) bindDesktop(id string, observation claudeGuestSnapshot) (changed bool, destination string, restart bool) {
	if id == "default" && list.DefaultDesktopRemoved {
		return false, id, false
	}
	owner := list.desktopOwner(id)
	if !observation.LoggedIn {
		if owner != nil && owner.DesktopStatus != "signed_out" {
			owner.DesktopStatus = "signed_out"
			return true, id, false
		}
		return false, id, false
	}
	subject := observation.subject()
	if subject == "" || observation.Organization == "" {
		return false, id, false
	}
	// A confirmed Code replacement pins even legacy/default displays. A
	// delayed Desktop observation must not move the display to the old login.
	if id == "default" && list.RestoredDefault != nil {
		if a := list.find(list.RestoredDefault.AccountID); a != nil && a.Rebind != nil && a.subject() != subject {
			return false, id, false
		}
		target := list.accountForDesktopLogin(list.bySubject(subject), observation)
		if list.RestoredDefault.AccountID == target.ID {
			return false, id, false
		}
		// Restart this display with the observed account's Code profile and
		// network, leaving its independently registered display untouched.
		list.RestoredDefault.AccountID = target.ID
		return true, id, true
	}
	if owner != nil && claudeIdentityHash(owner.Email, owner.Organization) == subject {
		if owner.DesktopStatus != "ready" {
			owner.DesktopStatus = "ready"
			return true, id, false
		}
		return false, id, false
	}
	if owner != nil && (owner.BrowserProfile && id != "default" || owner.Rebind != nil) {
		if owner.Email == "" && list.bySubject(subject) == nil {
			owner.Email, owner.Organization = observation.email(), strings.TrimSpace(observation.Organization)
			owner.DesktopStatus, owner.CodeUnlinked = "ready", true
			list.undismissDefault(subject)
			return true, id, false
		}
		// This display owns persistent web data and a chosen route. A
		// different login cannot inherit the profile or take its profile.
		if owner.DesktopStatus != "identity_conflict" {
			owner.DesktopStatus = "identity_conflict"
			return true, id, false
		}
		return false, id, false
	}
	if owner == nil && id != "default" && id != list.PendingDesktop {
		return false, id, false
	}
	if owner != nil {
		owner.DesktopInstanceID = ""
		owner.DesktopStatus = ""
	}
	if list.PendingDesktop == id {
		list.PendingDesktop = ""
	}
	existing := list.bySubject(subject)
	existingCodeProfile := id == "default" && existing != nil && validClaudeID(existing.guestID())
	target := list.accountForDesktopLogin(existing, observation)
	// A browser-only account already owns a display and its credentials.
	// Start Desktop on that display instead of taking the new window's cookies.
	if target.BrowserProfile && target.DesktopInstanceID == "" && id != "default" {
		target.DesktopInstanceID = target.BrowserInstanceID
	}
	dest := target.DesktopInstanceID
	if dest != "" && dest != id {
		if list.DesktopRedirects == nil {
			list.DesktopRedirects = map[string]string{}
		}
		// Flatten aliases so a viewer holding an older ID can reconnect directly.
		for old, v := range list.DesktopRedirects {
			if v == id {
				list.DesktopRedirects[old] = dest
			}
		}
		list.DesktopRedirects[id] = dest
		delete(list.DesktopLabels, id)
		return true, dest, true
	}
	target.DesktopInstanceID = id
	target.DesktopStatus = "ready"
	// The default Desktop needs a new process to read the existing Code profile.
	return true, id, owner != nil || existingCodeProfile
}

func (list *claudeAccountList) accountForDesktopLogin(target *claudeAccount, observation claudeGuestSnapshot) *claudeAccount {
	if target == nil {
		target = list.addAccount(claudeAccount{ID: randomToken()[:24], Source: "managed", Status: "signed_out", CodeUnlinked: true, Label: observation.email(), Email: observation.email(), Organization: observation.Organization})
	}
	list.undismissDefault(observation.subject())
	return target
}

func (s *Server) inspectDesktops(ctx context.Context) (map[string]desktopObservation, error) {
	return s.readDesktopInspection(ctx, desktopInspection)
}

func (s *Server) readDesktopInspection(ctx context.Context, probe string) (map[string]desktopObservation, error) {
	// The catalog includes stopped profiles and identity snapshots. Use the
	// shared connection's larger reply allowance, as for usage history.
	data, _, err := s.guestSharedInput(ctx, "exec /usr/bin/python3 -I -c "+shellescape.Quote(probe), nil, 4<<20)
	var observations map[string]desktopObservation
	if err != nil || json.Unmarshal(data, &observations) != nil {
		return nil, errors.New("无法读取 Desktop 运行状态")
	}
	return observations, nil
}

// A catalog refresh follows every account change. Don't block a new terminal
// on its SSH round trip. Only reconcile observations of the same registry.
func (s *Server) refreshDesktopCatalog(ctx context.Context, loginEvent bool) (map[string]desktopObservation, error) {
	for {
		revision := s.desktopCatalogRevision.Load()
		observed, err := s.inspectDesktops(ctx)
		if err != nil {
			return nil, err
		}
		if loginEvent {
			s.op.Lock()
		} else if !s.op.TryLock() {
			return observed, nil
		}
		if revision != s.desktopCatalogRevision.Load() {
			s.op.Unlock()
			// A poll can defer to the newer catalog. A login notification
			// may be the only one, so read the current owner before binding.
			if loginEvent && ctx.Err() == nil {
				continue
			}
			return observed, ctx.Err()
		}
		defer s.op.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if loginEvent {
			defer s.desktopCatalogRevision.Add(1)
		}
		return observed, s.reconcileDesktops(ctx, observed)
	}
}

// Called with the operation lock. Persist the new owner before using its route
// or Code configuration, and close the old execution scope before rebinding it.
func (s *Server) reconcileDesktops(ctx context.Context, observed map[string]desktopObservation) error {
	m := &s.claudeAccounts
	m.mu.Lock()
	list, err := s.loadClaudeAccounts()
	if err == nil && list.migrateDesktopInstances(observed) {
		err = s.saveClaudeAccounts(list)
	}
	m.mu.Unlock()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(observed))
	for id := range observed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		v := observed[id]
		if !v.Running || v.Identity == nil {
			continue
		}
		m.mu.Lock()
		list, err := s.loadClaudeAccounts()
		if err != nil {
			m.mu.Unlock()
			return err
		}
		if redirect := list.DesktopRedirects[id]; redirect != "" || (id == "default" && list.DefaultDesktopRemoved) {
			m.mu.Unlock()
			// A previously retired default service can be reopened by legacy UI.
			if id == "default" {
				if err := s.stopDesktopInstance(ctx, id); err != nil {
					return err
				}
				v.Running = false
				observed[id] = v
			}
			continue
		}
		changed, dest, restart := list.bindDesktop(id, *v.Identity)
		if !restart && dest == id && s.importDesktopHistory(ctx, list.desktopOwner(id), id, v, changed) {
			changed = true
		}
		if owner := list.desktopOwner(dest); owner != nil && validClaudeID(dest) && !owner.BrowserProfile {
			owner.BrowserProfile, owner.BrowserInstanceID = true, dest
			changed = true
		}
		if !changed {
			m.mu.Unlock()
			continue
		}
		if restart {
			if err := s.stopDesktopInstance(ctx, id); err != nil {
				m.mu.Unlock()
				return err
			}
			v.Running = false
			observed[id] = v
		}
		err = s.saveClaudeAccounts(list)
		var target claudeAccount
		if a := list.desktopOwner(dest); a != nil {
			target = *a
		}
		m.mu.Unlock()
		if err != nil {
			return err
		}
		if restart && !observed[dest].Running {
			if err := s.startBoundDesktop(ctx, dest, target); err != nil {
				return err
			}
			observed[dest] = desktopObservation{Running: true}
		}
	}
	return nil
}

func (s *Server) startBoundDesktop(ctx context.Context, id string, a claudeAccount) error {
	if id == "default" {
		return s.startClaudeDesktop()
	}
	return s.changeAccountDesktop(ctx, id, a, "start")
}

func (s *Server) stopDesktopInstance(ctx context.Context, id string) error {
	if id == "default" {
		_, err := s.guest(ctx, stopDefaultDesktop)
		return err
	}
	return s.changeAccountDesktop(ctx, id, claudeAccount{}, "stop")
}

func (a *claudeAccount) needsHistoryReload(v desktopObservation) bool {
	return a.Rebind != nil && a.Rebind.Imported > 0 && a.Rebind.ImportedGeneration == v.Generation &&
		v.Running && !v.BrowserOnly && v.Identity != nil && v.Identity.LoggedIn && v.Identity.subject() == a.subject()
}

// Restart only the window which cached the old list. A delayed click after a
// manual restart, sign-out or another replacement must leave the new one alone.
func (s *Server) reopenImportedDesktop(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID         string `json:"id"`
		AccountID  string `json:"account_id"`
		Generation int    `json:"generation"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if !validDesktopInstance(input.ID) || !validClaudeID(input.AccountID) || input.Generation <= 0 {
		http.Error(w, errRebindChanged.Error(), http.StatusConflict)
		return
	}
	s.launchRequest(w, r, "desktop-instance-reopen", func() error {
		ctx := s.operationContext()
		s.claudeAccounts.mu.Lock()
		list, err := s.loadClaudeAccounts()
		s.claudeAccounts.mu.Unlock()
		if err != nil {
			return err
		}
		a := list.desktopOwner(input.ID)
		if a == nil || a.ID != input.AccountID {
			return errRebindChanged
		}
		observed, err := s.inspectDesktops(ctx)
		if err != nil {
			return err
		}
		v := observed[input.ID]
		if input.Generation != v.Generation || !a.needsHistoryReload(v) {
			return errRebindChanged
		}
		if err := s.stopDesktopInstance(ctx, input.ID); err != nil {
			return err
		}
		return s.startBoundDesktop(ctx, input.ID, *a)
	})
}

func (s *Server) desktopCatalog(w http.ResponseWriter, r *http.Request) {
	supported := s.accountDesktopsSupported()
	observed := map[string]desktopObservation{}
	if supported && s.vmRunning() {
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		var err error
		observed, err = s.refreshDesktopCatalog(ctx, false)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
	}
	for _, v := range observed {
		if v.Running {
			s.watchDesktopLogins()
			break
		}
	}
	s.claudeAccounts.mu.Lock()
	list, err := s.loadClaudeAccounts()
	s.claudeAccounts.mu.Unlock()
	if err != nil {
		requestError(w, err)
		return
	}
	accounts := make([]desktopEntry, 0, len(list.Accounts))
	instances := make([]desktopEntry, 0, len(list.Accounts)+1)
	add := func(id string) {
		e := list.desktopEntry(id)
		e.Running = observed[id].Running
		e.Generation = observed[id].Generation
		if owner := list.desktopOwner(id); owner != nil && owner.needsHistoryReload(observed[id]) {
			e.ImportedSessions = owner.Rebind.Imported
		}
		e.BrowserOnly = observed[id].BrowserOnly
		if e.Running && e.BrowserOnly && validClaudeID(id) {
			s.observeAccountBrowser(id, e.Generation)
		}
		instances = append(instances, e)
	}
	if list.hasDefaultDesktop() {
		add("default")
	}
	for _, a := range list.Accounts {
		e := desktopEntry{ID: a.ID, AccountID: a.ID, Number: a.Number, Label: a.Label, Running: observed[a.DesktopInstanceID].Running, BrowserRemoved: a.BrowserRemoved}
		accounts = append(accounts, e)
		if a.hasBrowser() && a.BrowserInstanceID != a.DesktopInstanceID {
			add(a.BrowserInstanceID)
		}
		if a.DesktopInstanceID != "" && a.DesktopInstanceID != "default" {
			add(a.DesktopInstanceID)
		}
	}
	if list.UnboundBrowser != "" {
		add(list.UnboundBrowser)
	}
	if list.PendingDesktop != "" {
		add(list.PendingDesktop)
	}
	jsonReply(w, map[string]any{"supported": supported, "accounts": accounts, "instances": instances, "redirects": list.DesktopRedirects, "default_removed": list.DefaultDesktopRemoved})
}

// needsDesktopIdentityObservation reports whether a Desktop launch still needs
// live identity discovery via Desktop debug logging and desktop-identity.py.
// Ready bound accounts without a pending Rebind history import launch cleanly
// unless the guest is still missing its local identity marker.
func needsDesktopIdentityObservation(owner *claudeAccount) bool {
	if owner == nil || strings.TrimSpace(owner.Email) == "" {
		return true
	}
	if owner.DesktopStatus != "ready" {
		return true
	}
	if owner.Rebind != nil && owner.Rebind.Desktop != nil {
		return true
	}
	return false
}

// The legacy window retains its original HOME, keyring and Desktop data. Add
// the assigned network to that same service when it is next launched.
func (s *Server) defaultDesktopScope(ctx context.Context) (string, error) {
	m := &s.claudeAccounts
	m.mu.Lock()
	list, err := s.loadClaudeAccounts()
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	if list.DefaultDesktopRemoved {
		return "", errors.New("默认 Desktop 已删除，请从实例列表打开其他 Desktop")
	}
	if list.DesktopRedirects["default"] != "" {
		return "", errors.New("此 Desktop 已归入已有实例，请从实例列表打开")
	}
	const directory = "/run/systemd/system/desktop-session.service.d"
	const override = directory + "/40-account.conf"
	const marker = directory + "/account-scope"
	account := list.desktopOwner("default")
	if list.RestoredDefault != nil {
		account = list.find(list.RestoredDefault.AccountID)
	}
	if account == nil {
		return "sudo rm -f -- " + override + " " + marker + "\n", nil
	}
	mode := "shared"
	observe := "0"
	if needsDesktopIdentityObservation(account) {
		observe = "1"
	}
	config := "[Service]\nBindReadOnlyPaths=" + marker + ":/run/desktop-session/account-scope\nEnvironment=DESKTOP_IDENTITY_OBSERVE=" + observe + "\n"
	subject := claudeIdentityHash(account.Email, account.Organization)
	scope := account.ID + " " + mode + " " + account.guestID() + " " + subject
	// Email login can start entirely inside Desktop. Its browser may have
	// been claimed before the account existed and have a different ID.
	if account.DesktopInstanceID == "default" && account.hasBrowser() {
		scope += " " + account.BrowserInstanceID
	}
	return "sudo install -d -m 0755 " + directory + "\nprintf '%s\\n' " + shellescape.Quote(scope) + " | sudo tee " + marker + " >/dev/null\nprintf %s " + shellescape.Quote(config) + " | sudo tee " + override + " >/dev/null\n", nil
}
