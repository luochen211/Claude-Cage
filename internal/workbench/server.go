package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/containerenv"
	"github.com/Lee-xeo/Claude-Cage/internal/controlapi"
	"github.com/Lee-xeo/Claude-Cage/internal/desktopclient"
	"github.com/Lee-xeo/Claude-Cage/internal/diagnostics"
	"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"
	"github.com/Lee-xeo/Claude-Cage/internal/guestos"
	"github.com/Lee-xeo/Claude-Cage/internal/hostimage"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
	"github.com/Lee-xeo/Claude-Cage/internal/usererror"
	"github.com/Lee-xeo/Claude-Cage/internal/vmname"
)

type Server struct {
	clientState             desktopclient.State
	shellLoginWatch         shellLoginWatchState
	desktopCatalogRevision  atomic.Uint64
	desktopLoginWatch       desktopWatchState
	browserDelivery         func(context.Context, claudeAccount, browserLink) error
	desktopAction           func(context.Context, string, claudeAccount, string) error
	claudeDesktopHooks      *claudeDesktopTestHooks
	desktopViews            displayViewDemand
	desktopDisplayUpdate    func(bool) error
	mobileDesktopGuestFiles func(context.Context, string, string, io.Reader, string) (map[string]any, error)
	browserViews            displayViewDemand
	accountBrowserViews     sync.Map // desktop instance ID -> *accountBrowserView
	accountBrowserUpdate    func(string, bool) error
	desktopStatus           desktopStatusCache
	clipboardSelections     clipboardSelections
	clipboardCancel         context.CancelFunc
	clipboardDone           chan struct{}
	clipboardDesktop        string
	clipboardGuestSession   string
	agentAwake              agentAwakeController
	phones                  mobilePairing
	instanceID              string
	clientOnly              bool
	desktopEntry            bool
	appUpdateConfigPath     string
	remote                  *desktopclient.Gateway
	account                 *localAccount
	identity                ControllerIdentity
	guestManifest           *cage.GuestManifest
	guestUpdateRequired     bool
	guestUpdateError        string
	storageRecoveryError    string
	missingStorageDirectory string
	closing                 bool
	shutdown                func()
	claudeAccounts          claudeAccountManager
	tokenUsage              tokenUsageService

	favoriteStore                                    favoriteStore
	guestThemeMu                                     sync.Mutex
	browserControl                                   *browserClient
	browserTabOpens                                  int
	browserTabOpenSince                              time.Time
	browserTabOpenUntil                              time.Time
	guestLink                                        guestLink
	op                                               sync.Mutex
	profile, configPath, exe, origin, token, session string
	mu                                               sync.Mutex
	preferences                                      Preferences
	jobs                                             jobManager
	desktopAppOps                                    desktopAppOpManager
	desktopAppOpRunner                               func(context.Context, desktopAppTarget, string) error
	desktopOnboardingUntil                           time.Time
	desktopOnboardingReleased                        bool
	ready                                            bool
	location                                         *Location
	lastSettingsProbe                                *Location // diagnostics only, never used for policy evaluation
	exitProbeError                                   string
	locationError                                    string
	networkIntentError                               string
	credentials                                      guestCredentials
	desktopFileOwners                                map[string]desktopFileBinding
	terminals                                        terminalManager
	notifications                                    notificationHub
	mobileNotifications                              mobileNotificationHub
	mobileCLI                                        mobileCLIStore
	conversationMu                                   sync.Mutex
	conversationDiscovered                           conversationDiscovery       // guarded by conversationMu
	conversationViews                                map[string]conversationView // guarded by conversationMu
	conversationGeneration                           atomic.Uint64
	proxyStore                                       managedproxy.StoreReader // read-only monitor parses
	monitorTimingMu                                  sync.Mutex
	monitorTimingLogs                                map[string]monitorTimingLog
	mobileConnectMu                                  sync.Mutex
	audioClients                                     int
	audioInputClients                                int
	baseShare                                        *projectShare
	projectShares                                    map[string]*projectShare
	hostCLIUses                                      map[*hostCLIUse]bool
	hostCLIBrowser                                   hostCLIFocus
	localBrowser                                     *localBrowser // protected by hostPagesMu
	hostPagesMu                                      sync.Mutex    // serialize page startup with plugin changes; lock after op (if needed), before mu
	hostPages                                        *hostTools    // local page services, owned by the workbench
	hostTools                                        *hostTools    // environment plugins and Claude connection
	hostToolsRemoved                                 bool
	hostMarket                                       hostMarketCache
	hostMarketStats                                  hostMarketStatsCache
	hostGrants                                       *desktopclient.HostGrants
	hostToolsConfigMu                                sync.Mutex
	hostGrantsOnce                                   sync.Once
	remoteApprovals                                  remoteApprovalHub
	clientBridge                                     serverClientPluginBridge
	// pluginSettingsMu serializes reading and writing plugin-settings.json.
	pluginSettingsMu sync.Mutex
	defaultPlugins   defaultPlugins
	// draftStoreOverride stands in for the guest extension-submissions folder in tests.
	draftStoreOverride string
	// safetyProbeControl stands in for the guest safety probe's SSH command in tests.
	safetyProbeControl func(context.Context, string) ([]byte, error)
	// tailnetTool stands in for the running Tailscale plugin in tests.
	tailnetTool             func(context.Context, string, json.RawMessage) (*mcp.CallToolResult, error)
	hostViewMu              sync.Mutex
	hostViewKeyData         []byte
	projectErrors           []projectShareError
	clientMounts            map[string]*guestClientMount
	clientWorkspace         string
	safety                  safetyState
	recovery                networkRecovery
	locations               map[string]Location
	monitorCancel           context.CancelFunc
	networkMonitorDone      chan struct{}
	projectOperationWaiters int
	monitorSafetyOp         sync.Mutex
	safetyOp                sync.Mutex
	networkPaused           bool
	proxyNetworkLost        bool
	proxyNetworkRetry       time.Time
	proxyRebindFailures     int
	proxyRebindNIC          string
	pendingProxyRefresh     *pendingProxyRefresh // Accessed by serialized proxy operations.
	proxyInterfaceLost      bool
	proxyInterfaceError     string
	proxyBindingCheck       proxyBindingCheck
	checkCancel             context.CancelFunc
	lifeContext             context.Context
	lifeCancel              context.CancelFunc
	monitors                sync.WaitGroup
	activities              sync.WaitGroup
	closeOnce               sync.Once
	closeErr                error
	deviceReset             deviceResetHooks
	abandonedVMState        func(context.Context, string) (bool, error)
	controlPublished        bool

	// guestUpdateGeneration changes whenever an attach, update or stop
	// decides guestUpdateRequired, so a slower version query cannot
	// overwrite a newer decision.
	guestUpdateGeneration uint64

	// projectPluginRestarts runs one project switch's plugin restarts at a time.
	projectPluginRestarts sync.Mutex
}

func randomToken() string { return desktopclient.RandomToken() }

func Serve(configPath string) error {
	return desktopclient.WithListener(configPath, func(l *desktopclient.Listener) error { return serve(l, "") })
}

// ServeDesktop is the desktop window's connection gateway. Its control lock and
// logs live separately from the workload it may later attach to.
func ServeDesktop(fullConfigPath string) error {
	return desktopclient.WithListener(desktopclient.DesktopConfigPath(fullConfigPath), func(l *desktopclient.Listener) error { return serve(l, fullConfigPath) })
}

func newPreferences() Preferences {
	return Preferences{Keyboard: defaultKeyboard(), AutoTimezone: true, AutoLanguage: true, ProjectFileCache: true, HostPluginsOff: desktopclient.HostCommandsPlugin}
}

func serve(l *desktopclient.Listener, fullConfigPath string) (returned error) {
	profile, configPath, exe := l.Profile, l.ConfigPath, l.Executable
	if err := diagnostics.New(profile).ImportLegacy(profile); err != nil {
		diagnostics.Log("warn", "diagnostics", "legacy log import failed: "+err.Error())
	}
	var err error
	s := &Server{profile: profile, configPath: configPath, exe: exe, origin: l.Origin, token: l.Token, session: l.Session, preferences: newPreferences()}
	s.desktopEntry = fullConfigPath != ""
	s.appUpdateConfigPath = configPath
	if fullConfigPath != "" {
		s.appUpdateConfigPath = fullConfigPath
	}
	workload := !s.desktopEntry
	if s.desktopEntry {
		if err = importDesktopConnections(filepath.Dir(fullConfigPath), profile); err != nil {
			return err
		}
		s.clientState.TrackInitialWindow()
		s.remote = desktopclient.NewDesktopGateway(profile, NewDesktopLocalController(fullConfigPath, exe))
	} else {
		s.remote = desktopclient.NewGateway(profile)
	}
	s.remote.UIApprovalAsk = s.clientState.UIApprovals.Ask
	defer s.clientState.UIApprovals.Close()
	defer s.remote.Close()
	if workload {
		if err = cage.RecoverStorage(context.Background(), profile, nil); err != nil {
			s.failStorageRecovery(err)
		}
		s.instanceID, err = ensureRemoteInstance(profile)
		if err != nil {
			return err
		}
		s.account, err = loadLocalAccount(profile)
		if err != nil {
			return err
		}
		defer s.account.lock()
		defer func() { returned = errors.Join(returned, s.closeService()) }()
		if b, e := os.ReadFile(filepath.Join(profile, "workbench.json")); e == nil {
			// Existing profiles without this field used manual language settings.
			s.preferences.AutoLanguage = false
			s.preferences.HostPluginsOff = ""
			_ = json.Unmarshal(b, &s.preferences)
		}
		if !s.storageRecoveryStatus().Required {
			if err = s.prepareEnvironment(); err != nil {
				return err
			}
			// One read for the home screen. Later polls reuse this snapshot.
			s.cacheDeletedStorage()
		}
		// Invalid intent keeps the gate paused and its error visible in status.
		s.restoreNetworkIntent()
		if s.preferences.Keyboard == "" {
			s.preferences.Keyboard = defaultKeyboard()
		}
		if _, e := os.Stat(configPath); os.IsNotExist(e) {
			if err = writePrivate(configPath, defaultConfig()); err != nil {
				return err
			}
		}
		s.bundledPlugins().ensure()
		if e := s.retireLocalProxyCore(); e != nil {
			// Revoke the gate even if the old process cannot be stopped.
			// Keep the workbench available for importing its replacement.
			s.safety.monitorError = "旧代理核心尚未停止，请迁移到远程节点后重新应用；外网保持关闭"
			diagnostics.Log("error", "proxy", "停止旧代理核心失败："+e.Error())
		}
		go func() {
			if e := managedproxy.SweepPreflight(profile); e != nil {
				diagnostics.Log("warn", "proxy", "清理遗留候选代理失败："+e.Error())
			}
		}()
		// A previously running VM cannot keep an unmanaged endpoint online.
		if cfg, e := loadConfig(configPath); e != nil || cfg.RequireManagedProxy(profile) != nil {
			_ = s.closeProxyGate("尚未配置有效节点，外网保持关闭")
		}
		if s.networkPaused {
			_ = s.closeProxyGate("网络保持暂停，请手动恢复后再联网")
		}
		if err := s.loadAgentAwake(); err != nil {
			diagnostics.Log("warn", "agent-awake", err.Error())
		}
		defer s.stopAgentAwake(false)
		s.startMonitors()
		if err = s.restorePhone(); err != nil {
			s.phones.status = "无法恢复手机配对，请移除旧记录后重试"
		}
		defer s.stopPhone()
	}
	s.identity, err = l.Publish()
	if err != nil {
		return err
	}
	s.controlPublished = true
	var watch func(<-chan struct{})
	if !workload {
		defer os.Remove(filepath.Join(profile, "control.json"))
		watch = s.endpoint().WatchDesktopOwners
	}
	return l.Serve(func(shutdown func()) http.Handler {
		s.shutdown = shutdown
		return s.handler()
	}, s.beginClose, watch)
}
func (s *Server) handler() http.Handler {
	client := desktopclient.EndpointSource(s.endpoint)
	mux := client.Routes()
	s.agentRoutes(mux)
	s.mobileCLIRoutes(mux)
	s.mobileSurfaceRoutes(mux)
	mux.HandleFunc("GET /api/agent-awake", s.agentAwakeSettings)
	mux.HandleFunc("POST /api/agent-awake", s.agentAwakeSettings)
	mux.HandleFunc("GET /api/mobile-pair", s.phoneStatus)
	mux.HandleFunc("POST /api/mobile-pair", s.pairPhone)
	mux.HandleFunc("DELETE /api/mobile-pair", s.removePhone)
	mux.HandleFunc("POST /api/mobile/device", s.reportPhoneDevice)
	if !s.desktopEntry && !s.clientOnly {
		mux.HandleFunc("POST /api/handoff", s.handoff)
		mux.HandleFunc("POST /api/desktop-local/trusted-login", s.localTrustedLogin)
		mux.HandleFunc("POST /api/desktop-local/{action}", s.desktopLocalControl)
	}
	mux.HandleFunc("GET /api/app-clones", s.appClones)
	mux.HandleFunc("POST /api/app-clones", s.appClones)
	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("GET /api/host-cli", s.hostCLI)
	mux.HandleFunc("GET /api/environment/initialization", s.initialization)
	mux.HandleFunc("POST /api/environment/initialization", s.initialization)
	mux.HandleFunc("GET /api/remote/manifest", s.remoteManifest)
	mux.HandleFunc("GET /api/projects/directories", s.projectDirectories)
	mux.HandleFunc("POST /api/input", s.remoteInput)
	mux.HandleFunc("GET /api/diagnostics", s.diagnosticStatus)
	mux.HandleFunc("GET /api/diagnostics/export", s.diagnosticExport)
	mux.HandleFunc("GET /api/claude-accounts", s.listClaudeAccounts)
	mux.HandleFunc("POST /api/claude-accounts", s.mutateClaudeAccounts)
	mux.HandleFunc("POST /api/claude-account-browsers", s.newAccountBrowser)
	mux.HandleFunc("DELETE /api/claude-account-browsers/{id}", s.removeAccountBrowser)
	mux.HandleFunc("GET /api/token-usage", s.usage().get)
	mux.HandleFunc("POST /api/token-usage", s.usage().mutate)
	mux.HandleFunc("GET /api/vault", s.vaultList)
	mux.HandleFunc("POST /api/vault", s.vaultMutation)
	mux.HandleFunc("POST /api/vault/browser", s.vaultBrowser)
	mux.HandleFunc("GET /api/account", s.accountStatus)
	mux.HandleFunc("POST /api/account/{action}", s.accountAction)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("GET /api/host/interfaces", s.hostInterfaces)
	mux.HandleFunc("GET "+controlapi.SSHImportPath, s.receiveSSHMigration)
	mux.HandleFunc("POST "+controlapi.SSHImportPath, s.receiveSSHMigration)
	mux.HandleFunc("GET "+desktopclient.HostBrowserPath, s.hostBrowser)
	mux.HandleFunc("GET /api/host-tools", s.getHostTools)
	mux.HandleFunc("POST /api/host-tools", s.setHostTools)
	mux.HandleFunc("POST "+controlapi.HostViewCallPath, s.callHostTool)
	mux.HandleFunc("GET /api/host-tools/market", s.getHostMarket)
	mux.HandleFunc("GET /api/host-tools/market/stats", s.getHostMarketStats)
	mux.HandleFunc("GET /api/host-tools/drafts", s.getHostPluginDrafts)
	mux.HandleFunc("GET /api/host-tools/drafts/file", s.getHostPluginDraftFile)
	mux.HandleFunc("POST /api/host-tools/drafts/install", s.installHostPluginDraft)
	mux.HandleFunc("POST /api/host-tools/drafts/discard", s.discardHostPluginDraft)
	mux.HandleFunc("GET /api/host-tools/sync", s.getHostPluginSync)
	mux.HandleFunc("POST /api/host-tools/sync", s.syncHostPlugin)
	mux.HandleFunc("POST /api/host-tools/approvals/channel", s.remoteApprovalChannel)
	mux.HandleFunc("GET /api/host-tools/approvals/events", s.endpoint().HostApprovalEvents)
	mux.HandleFunc("POST /api/host-tools/approvals/{id}", s.endpoint().HostApprovalRespond)
	mux.HandleFunc("POST /api/host-tools/client-bridge", s.remoteClientPluginBridge)
	mux.HandleFunc("GET "+desktopclient.HostPluginIconPath, s.hostPluginIcon)
	mux.HandleFunc("GET /api/notifications/events", s.notificationEvents)
	mux.HandleFunc("POST /api/projects/open", s.openProject)
	mux.HandleFunc("POST /api/projects/save", s.saveProject)
	mux.HandleFunc("POST /api/projects/remove", s.removeProject)
	mux.HandleFunc("POST /api/projects/refresh", s.refreshProjectFiles)
	mux.HandleFunc("POST /api/projects/client-share", s.guestClientShare)
	mux.HandleFunc("GET /api/projects/client-share", s.guestClientShare)
	mux.HandleFunc("GET /api/environment/versions", s.environmentVersions)
	mux.HandleFunc("POST /api/environment/device-check", s.deviceCheck)
	mux.HandleFunc("GET /api/environment/guest-profile", s.guestProfileOptions)
	mux.HandleFunc("POST /api/environment/guest-profile/preview", s.guestProfileOptions)
	s.registerCacheMaintenance(mux)
	s.registerDeviceReset(mux)
	mux.HandleFunc("GET /api/environment/guest-systems", s.guestInstallation)
	mux.HandleFunc("DELETE /api/environment/guest-systems", s.guestInstallation)
	mux.HandleFunc("GET /api/environment/storage", s.environmentStorage)
	mux.HandleFunc("POST /api/environment/storage", s.environmentStorage)
	mux.HandleFunc("POST /api/environment/storage/recover", s.recoverEnvironmentStorage)
	mux.HandleFunc("GET /api/environment/resources", s.resourceStatus)
	mux.HandleFunc("POST /api/environment/resources", s.applyResources)
	mux.HandleFunc("POST /api/environment/update", s.updateEnvironment)
	mux.HandleFunc("POST /api/environment/tools", s.updateEnvironmentTools)
	mux.HandleFunc("GET /api/host/debian-mirrors", s.hostDebianMirrors)
	mux.HandleFunc("POST /api/host/debian-mirrors", s.chooseDebianMirror)
	mux.HandleFunc("GET /api/appearance", s.getAppearance)
	mux.HandleFunc("GET /api/favorites", s.serveFavorites)
	mux.HandleFunc("POST /api/favorites", s.serveFavorites)
	mux.HandleFunc("POST /api/appearance", s.saveAppearance)
	mux.HandleFunc("GET /api/appearance/codex", s.codexAppearance)
	mux.HandleFunc("POST /api/appearance/guest-theme", s.syncGuestAppearance)
	mux.HandleFunc("POST /api/settings/probe", s.probe)
	mux.HandleFunc("POST /api/settings/dns-check", s.checkDNS)
	mux.HandleFunc("GET /api/proxy", s.proxyStatus)
	mux.HandleFunc("GET /api/proxy/local-configs", s.proxyLocalConfigs)
	mux.HandleFunc("POST /api/proxy/delay", s.proxyDelay)
	mux.HandleFunc("GET /api/proxy/connections", s.proxyConnections)
	mux.HandleFunc("GET /api/proxy/logs", s.proxyLogs)
	mux.HandleFunc("POST /api/proxy/{action}", s.proxyMutation)
	mux.HandleFunc("POST /api/settings", s.saveSettings)
	mux.HandleFunc("POST /api/restore", s.restore)
	mux.HandleFunc("POST /api/start", s.start)
	mux.HandleFunc("POST /api/stop", s.stop)
	mux.HandleFunc("POST /api/safety/check", s.safetyCheck)
	mux.HandleFunc("POST /api/safety/repair-share", s.repairShare)
	mux.HandleFunc("POST /api/safety/close", s.pauseNetwork)
	mux.HandleFunc("GET /api/safety/report", s.safetyExport)
	mux.HandleFunc("GET /api/tailscale", s.tailnet)
	mux.HandleFunc("POST /api/tailscale/{action}", s.tailnet)
	mux.HandleFunc("GET /api/browser/tabs", s.browser)
	mux.HandleFunc("GET /api/browser/events", s.browserEvents)
	mux.HandleFunc("POST /api/browser/clipboard", s.browserClipboard)
	mux.HandleFunc("GET /api/browser/preferences", s.browserPreferences)
	mux.HandleFunc("POST /api/browser/preferences", s.browserPreferences)
	mux.HandleFunc("POST /api/browser/extensions/upload", s.browserExtensionUpload)
	mux.HandleFunc("POST /api/browser/{action}", s.browser)
	mux.HandleFunc("POST /api/input/image", s.imageInput)
	mux.HandleFunc("POST /api/input/text", s.textInput)
	mux.HandleFunc("POST /api/input/paste/start", s.pasteInputStart)
	mux.HandleFunc("POST /api/input/paste/cancel", s.pasteInputCancel)
	mux.HandleFunc("POST /api/input/files/{action}", s.fileInputAction)
	mux.HandleFunc("POST /api/input/files/{target}/{id}", s.fileInputUpload)
	mux.HandleFunc("GET /api/input/files/desktop/requests", s.desktopFileRequests)
	mux.HandleFunc("POST /api/input/files/desktop/open", s.desktopFileOpenAction)
	mux.HandleFunc("POST /api/browser/files/uploads/{id}", s.browserUpload)
	mux.HandleFunc("GET /api/browser/files/downloads/{id}", s.browserDownload)
	mux.HandleFunc("GET /api/browser/files/downloads/{id}/{action}", s.browserDownload)
	mux.HandleFunc("GET /api/browser/files/saved", s.savedBrowserDownloads)
	mux.HandleFunc("GET /api/vnc-credentials", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.ready {
			http.Error(w, "环境尚未就绪", 409)
			return
		}
		// The guest scrolls its page by the viewer's distance, outside the
		// display stream.
		jsonReply(w, map[string]any{"password": s.credentials.VNCPassword, "display_scale": s.credentials.DisplayScale, "dynamic_scale": s.credentials.DynamicScale, "pixel_wheel": true})
	})
	mux.HandleFunc("GET /api/vnc", s.vnc)
	mux.HandleFunc("GET /api/desktop-instances", s.desktopCatalog)
	mux.HandleFunc("POST /api/desktop-instances", s.newAccountDesktop)
	mux.HandleFunc("POST /api/desktop-instances/reopen-imported", s.reopenImportedDesktop)
	mux.HandleFunc("POST /api/desktop-instances/restore-default", s.restoreDefaultDesktop)
	mux.HandleFunc("DELETE /api/desktop-instances/{id}", s.deleteAccountDesktop)
	mux.HandleFunc("POST /api/desktop-instances/{id}/metadata", s.updateAccountDesktopMetadata)
	mux.HandleFunc("GET /api/desktop-instances/{id}/{action}", s.accountDesktop)
	mux.HandleFunc("POST /api/desktop-instances/{id}/{action}", s.accountDesktop)
	mux.HandleFunc("GET /api/desktop-apps/{plugin}/{app}/{action}", s.desktopApp)
	mux.HandleFunc("POST /api/desktop-apps/{plugin}/{app}/{action}", s.desktopApp)
	mux.HandleFunc("GET /api/claude-desktop", s.claudeDesktopStatus)
	mux.HandleFunc("GET /api/claude-desktop/vnc-credentials", s.claudeDesktopCredentials)
	mux.HandleFunc("GET /api/claude-desktop/vnc", s.claudeDesktopVNC)
	mux.HandleFunc("GET /api/claude-desktop/input", s.claudeDesktopInput)
	mux.HandleFunc("POST /api/claude-desktop/resize", s.claudeDesktopResize)
	mux.HandleFunc("POST /api/claude-desktop/{action}", s.claudeDesktopAction)
	mux.HandleFunc("GET /api/terminals", s.listTerminals)
	mux.HandleFunc("GET /api/audio", s.audio)
	mux.HandleFunc("GET /api/audio/input", s.audioInput)
	mux.HandleFunc("GET /api/clipboard", s.sharedClipboard)
	mux.HandleFunc("POST /api/clipboard/files", s.clipboardArchive)
	mux.HandleFunc("GET /api/clipboard/files/{id}", s.clipboardArchive)
	mux.HandleFunc("DELETE /api/clipboard/files/{id}", s.clipboardArchive)
	mux.HandleFunc("POST /api/terminals", s.newTerminal)
	mux.HandleFunc("POST /api/terminals/dismiss-ended", s.dismissEndedTerminals)
	mux.HandleFunc("POST /api/terminals/stop-running", s.stopRunningTerminals)
	mux.HandleFunc("DELETE /api/terminals/{id}", s.closeTerminal)
	mux.HandleFunc("POST /api/terminals/{id}/login-link", s.terminalLoginLink)
	mux.HandleFunc("POST /api/terminals/{id}/metadata", s.terminalSessionMetadata)
	mux.HandleFunc("GET /api/terminals/{id}/stream", s.terminalStream)
	return client.Handler(mux, &desktopclient.LocalRoutes{
		PluginView:        s.servePluginView,
		CheckInstallation: func() error { _, err := guestos.LoadInstallation(s.profile); return err },
		AuthenticateCLI: func(r *http.Request) bool {
			return desktopclient.EqualSecret(r.Header.Get(hostCLIHeader), hostCLIProof(s.token))
		},
		Serve: func(w http.ResponseWriter, r *http.Request) { s.serveLocal(mux, w, r) },
	})
}

func (s *Server) serveLocal(mux http.Handler, w http.ResponseWriter, r *http.Request) {
	ctx, finish, err := s.beginActivity(r.Context())
	if err != nil {
		http.Error(w, "后台正在更新，请重新打开 Cage。", http.StatusServiceUnavailable)
		return
	}
	defer finish()
	r = r.WithContext(ctx)
	accountRoute := r.URL.Path == "/api/account" || strings.HasPrefix(r.URL.Path, "/api/account/")
	bootstrapRoute := r.URL.Path == "/api/session" || r.URL.Path == "/api/launch" || r.URL.Path == "/api/handoff" || r.URL.Path == "/api/remote/manifest"
	trustedDesktop := s.hasTrustedView(r)
	phoneRoom := s.pairedPhoneRoom(r)
	if strings.HasPrefix(r.URL.Path, "/api/") && !accountRoute && !bootstrapRoute && !strings.HasPrefix(r.URL.Path, "/api/diagnostics") && !(r.Method == "GET" && r.URL.Path == "/api/appearance") {
		epoch, access := s.account.accessStateFor(trustedDesktop, phoneRoom != nil)
		if access != accountAccessGranted {
			if access == accountAccessDesktopOnly {
				w.Header().Set("X-Cage-Recovery", "desktop-account-mobile-access")
				http.Error(w, s.account.desktopOnlyMobileMessage(), http.StatusLocked)
				return
			}
			if access == accountAccessLocked && phoneRoom == nil && s.account.exists() && s.lockedAgentRead(w, r) {
				return
			}
			s.account.markMissingAccount(w)
			http.Error(w, "Cage 已锁定，请先登录", http.StatusLocked)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		ctx = context.WithValue(ctx, accountEpochKey{}, epoch)
		stop := context.AfterFunc(epoch, cancel)
		defer func() { stop(); cancel() }()
		if phoneRoom != nil {
			stopPhone := context.AfterFunc(phoneRoom, cancel)
			defer stopPhone()
		}
		r = r.WithContext(ctx)
	}
	defer interruptHTTPOnCancel(w, r)()
	response := &diagnosticResponse{ResponseWriter: w}
	w = response
	defer func() {
		if response.status >= 400 && r.URL.Path != "/api/diagnostics/events" {
			_ = diagnostics.New(s.profile).Record("warn", "http", fmt.Sprintf("%s %s returned %d", r.Method, r.Pattern, response.status))
		}
	}()
	defer func() {
		if failure := recover(); failure != nil {
			diagnostics.Log("error", "http", fmt.Sprintf("handler panic: %v\n%s", failure, debug.Stack()))
			panic(failure)
		}
	}()
	if !storageRecoveryRoute(r) {
		if err := s.requireStorageReady(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		// Writes may change session records; do not reuse a discovery
		// made before or during them.
		s.invalidateConversationDiscovery()
		defer s.invalidateConversationDiscovery()
	}
	mux.ServeHTTP(w, r)
}
func readJSON(w http.ResponseWriter, r *http.Request, v any, limits ...int64) bool {
	return desktopclient.ReadJSON(w, r, v, limits...)
}

func jsonReply(w http.ResponseWriter, v any) { desktopclient.JSONReply(w, v) }

func requestError(w http.ResponseWriter, err error) { desktopclient.RequestError(w, err) }

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if desktopclient.RequestInitiator(r) == desktopclient.JobInitiatorSetup {
		s.touchDesktopOnboarding()
	}
	if r.URL.Query().Get("view") == "runtime" {
		running := s.vmRunning()
		s.mu.Lock()
		open := s.networkOpenLocked(time.Now())
		state := hostCLIStatus{Ready: s.ready, Running: running, NetworkOpen: &open, NetworkPaused: s.networkPaused, Job: s.jobs.snapshot()}
		s.mu.Unlock()
		counts := s.terminals.counts()
		state.Terminals = &counts
		state.Job.Log = ""
		jsonReply(w, state)
		return
	}
	projects, groups, err := s.projectList()
	if err != nil {
		requestError(w, errors.New("无法读取项目列表，请检查项目配置"))
		return
	}
	directory := s.environmentDir()
	running := vmAlive(s.profile, directory)
	untrackedBuild := untrackedBaseBuild(s.profile)
	_, e := os.Stat(filepath.Join(s.profile, "previous-profile.json"))
	localStorage := s.localVMStorage()
	identity := cage.EnvironmentIdentityDir(s.profile)
	// Only snapshot in-memory state under the server lock. Disk access and
	// writes to a slow window must not hold up other clients.
	s.mu.Lock()
	projectError := ""
	if len(s.projectErrors) > 0 {
		projectError = "部分项目文件夹尚未连接，环境和浏览器可继续使用。"
	}
	if m := s.clientMounts[s.clientWorkspace]; s.clientWorkspace != "" && (m == nil || !m.live()) {
		projectError = "当前本机项目已断开，请重新共享或选择其他项目。"
	}
	view := map[string]any{
		"account_desktops_supported": s.accountDesktopsSupported(),
		"portable_browser_state":     1,
		"account_networks_supported": s.accountNetworksSupported(),
		"plugin_desktops_supported":  localStorage,
		"desktop_catalog_revision":   s.desktopCatalogRevision.Load(),
		"projects":                   projects, "project_groups": groups, "ready": s.ready, "vm_running": running,
		"workspace": s.workspaceLocked(), "environment_directory": directory,
		"environment_identity_directory": identity,
		"local_vm_storage":               localStorage, "project_error": projectError, "project_errors": slices.Clone(s.projectErrors),
		"storage_recovery": s.storageRecoveryStatusLocked(),
		"storage_missing":  s.missingStorageDirectory != "",
		"keyboard":         s.preferences.Keyboard, "auto_timezone": s.preferences.AutoTimezone, "job": s.jobs.snapshot(),
		"location": s.location, "network_error": s.currentNetworkErrorLocked(), "can_restore": e == nil,
		"network_paused": s.networkPaused, "network_open": s.networkOpenLocked(time.Now()),
		"safety": s.safety, "environment_update_required": s.guestUpdateRequired, "environment_update_error": s.guestUpdateError,
	}
	// environment_directory is the transfer folder used by existing layouts.
	// The unlocked local agent needs the previous storage path for storage.set.
	if desktopclient.RequestInitiator(r) == desktopclient.JobInitiatorAgent && s.missingStorageDirectory != "" {
		view["storage_missing_directory"] = s.missingStorageDirectory
	}
	if outage := s.interruptionStatusLocked(time.Now()); outage != nil {
		view["network_interruption"] = outage
	}
	if untrackedBuild != nil {
		view["untracked_base_build"] = untrackedBuild
	}
	if time.Now().Before(s.hostCLIBrowser.until) {
		view["host_cli_browser"] = s.hostCLIBrowser
	}
	s.mu.Unlock()
	view["abandoned_guests"] = s.abandonedGuestList()
	view["abandoned_environment"] = s.abandonedEnvironmentSystem()
	if system, err := s.installedLinuxSystem(); err != nil {
		view["guest_system_error"] = err.Error()
	} else if system != guestos.Debian13 {
		view["guest_system"] = system
	}
	jsonReply(w, view)
}

func (s *Server) hostInterfaces(w http.ResponseWriter, r *http.Request) {
	list, err := managedproxy.ListHostNICs(r.Context())
	if err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, map[string]any{"interfaces": list})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	c, err := loadConfig(s.configPath)
	if err != nil {
		requestError(w, err)
		return
	}
	s.mu.Lock()
	p := s.preferences
	s.mu.Unlock()
	jsonReply(w, settingsView(c, p))
}
func (s *Server) proposed(w http.ResponseWriter, r *http.Request) (savedProfile, bool) {
	v, _, ok := s.proposedWithOptions(w, r)
	return v, ok
}

func (s *Server) proposedWithOptions(w http.ResponseWriter, r *http.Request) (savedProfile, bool, bool) {
	var input struct {
		Settings
		LegacyLoginPreference *bool `json:"reuse_claude_login,omitempty"` // Accept older clients without changing login isolation.
		SaveStaticDraft       bool  `json:"save_static_draft"`
	}
	// Older clients omit preferences introduced after their release.
	s.mu.Lock()
	input.MobileRelay = s.preferences.MobileRelay
	input.BalancedDisplay = s.preferences.BalancedDisplay
	input.ProjectFileCache = s.preferences.ProjectFileCache
	input.TransferAllowUnclean = s.preferences.TransferAllowUnclean
	hostTools, hostPluginsOff := s.preferences.HostTools, s.preferences.HostPluginsOff
	input.Clock12Hour = s.preferences.Clock12Hour
	input.BrowserHomeURL = browserHomeURL(s.preferences)
	input.InstallTLS12Compat = s.preferences.InstallTLS12Compat
	input.TLSClientHelloSplit = s.preferences.TLSClientHelloSplit
	input.LocationIPInfoFallback = s.preferences.LocationIPInfoFallback
	input.LocationIP2LocationFallback = s.preferences.LocationIP2LocationFallback
	input.AutoDismissHostTerminals = s.preferences.AutoDismissHostTerminals
	input.CLIDisableTelemetry = s.preferences.CLIDisableTelemetry
	input.CLIDisableErrorReporting = s.preferences.CLIDisableErrorReporting
	input.CLIDisableGrowthBook = s.preferences.CLIDisableGrowthBook
	input.CLIDisableNonessentialTraffic = s.preferences.CLIDisableNonessentialTraffic
	input.EgressInterface = s.preferences.EgressInterface
	s.mu.Unlock()
	// Clients predating the DNS options keep the saved ones.
	if current, err := loadConfig(s.configPath); err == nil {
		input.DNSFallbackURLs = current.DNS.FallbackURLs()
		input.DNSPublicFallback = current.DNS.PublicFallback
		input.DNSBootstrapURLs = current.DNS.BootstrapURLs()
	}
	if !readJSON(w, r, &input) {
		return savedProfile{}, false, false
	}
	// The tools that act on this computer have their own route, open only to
	// this computer's window; saving settings never changes them.
	input.HostTools, input.HostPluginsOff = hostTools, hostPluginsOff
	old, err := loadConfig(s.configPath)
	if err != nil {
		requestError(w, err)
		return savedProfile{}, false, false
	}
	c, p, err := proposedSettings(input.Settings, old, s.profile)
	if err != nil {
		requestError(w, err)
		return savedProfile{}, false, false
	}
	return savedProfile{c, p}, input.SaveStaticDraft, true
}

var checkDNSFunc = cage.CheckDNS

func (s *Server) checkDNS(w http.ResponseWriter, r *http.Request) {
	v, ok := s.proposed(w, r)
	if !ok {
		return
	}
	p, err := managedproxy.Applied(s.profile, v.Config.ProxyURL, v.Config.ProxyRevision)
	if err != nil {
		requestError(w, err)
		return
	}
	if s.egressChanged(v.Preferences) {
		preflight, err := s.startCandidateProxy(r.Context(), p, v.Config, v.Preferences)
		if err != nil {
			requestError(w, err)
			return
		}
		defer preflight.Close()
		v.Config.ProxyURL = preflight.Endpoint
	}
	result, err := checkDNSFunc(r.Context(), v.Config)
	if err != nil {
		requestError(w, err)
		return
	}
	jsonReply(w, result)
}

func (s *Server) probe(w http.ResponseWriter, r *http.Request) {
	v, ok := s.proposed(w, r)
	if !ok {
		return
	}
	p, err := managedproxy.Applied(s.profile, v.Config.ProxyURL, v.Config.ProxyRevision)
	if err != nil {
		requestError(w, err)
		return
	}
	old, err := loadConfig(s.configPath)
	if err != nil {
		requestError(w, err)
		return
	}
	if !s.needsProxyPreflight(old, v.Config, p, v.Preferences) {
		if !s.vmRunning() {
			checkCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			ready := proxyInterfaceCoreRunning(checkCtx, s.profile, p)
			cancel()
			if !ready {
				requestError(w, usererror.New("验证代理出口", proxyNotReadyReason, "请先启动环境", nil))
				return
			}
		}
		if err := s.ensureProxyInterfaceBeforeUse(r.Context()); err != nil {
			requestError(w, err)
			return
		}
	}
	loc, observed, err := s.probeCandidateLocation(r.Context(), old, v.Config, v.Preferences)
	if observed != nil {
		if finishErr := s.finishLocationProbe(r.Context(), observed, v.Config, loc, err); finishErr != nil {
			requestError(w, finishErr)
			return
		}
	}
	if err != nil {
		if observed != nil && observed.Mode == cage.GateOpen && loc.IP == "" && cage.ExitProbeTransient(err) {
			s.mu.Lock()
			g := s.safety.Gate
			active := s.networkOpenLocked(time.Now()) && g.RunID == observed.RunID && g.Epoch == observed.Epoch
			s.mu.Unlock()
			if active {
				reason := "本次采样未取得出口地址"
				if errors.Is(err, cage.ErrExitProbeBlocked) {
					reason = "经所选代理可以访问连通性检查地址，但出口地址查询未得到应答"
				}
				err = usererror.New("验证代理出口", reason, transientExitProbeMessage, err)
			}
		}
		// Keep the observed address out of errors, logs and diagnostics. Only
		// the agent probe receives structured evidence on a failed lookup.
		var lookup *exitpolicy.LocationLookupError
		if desktopclient.RequestInitiator(r) == desktopclient.JobInitiatorAgent && loc.IP != "" && errors.As(err, &lookup) {
			w.Header().Set(desktopclient.MeasuredIPHeader, loc.IP)
			w.Header().Set(desktopclient.LocationErrorHeader, lookup.Code)
		}
		requestError(w, err)
		return
	}
	// A preview may use an unsaved interface. Never put it in the live
	// location cache or let a late reply overwrite a more recent preview.
	s.mu.Lock()
	if s.lastSettingsProbe == nil || loc.CheckedAt.After(s.lastSettingsProbe.CheckedAt) {
		s.lastSettingsProbe = &Location{IP: loc.IP, CountryCode: loc.CountryCode, Source: loc.Source,
			CheckedAt: loc.CheckedAt, Timezone: loc.Timezone, RetainedTimezone: loc.RetainedTimezone}
	}
	s.mu.Unlock()
	loc.IPClassification = exitpolicy.LookupIPClassification(r.Context(), filepath.Join(s.profile, "IP2PROXY.BIN"), loc.IP)
	jsonReply(w, loc)
}
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	v, saveStaticDraft, ok := s.proposedWithOptions(w, r)
	if !ok {
		return
	}
	kind := "settings"
	old, err := loadConfig(s.configPath)
	s.mu.Lock()
	previous := s.preferences
	s.mu.Unlock()
	if err == nil && sameEnvironmentConfig(old, v.Config) && !cliTelemetryPreferencesChanged(previous, v.Preferences) && previous.AutoTimezone == v.Preferences.AutoTimezone && previous.AutoLanguage == v.Preferences.AutoLanguage && previous.Workspace != v.Preferences.Workspace {
		kind = "project"
	}
	s.launchRequest(w, r, kind, func() error {
		s.mu.Lock()
		v.Preferences.BrowserHomeURL = s.preferences.BrowserHomeURL
		v.Preferences.BrowserEngine = s.preferences.BrowserEngine
		s.mu.Unlock()
		return s.applyWithOptions(v, true, saveStaticDraft)
	})
}
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	var v savedProfile
	b, e := os.ReadFile(filepath.Join(s.profile, "previous-profile.json"))
	if e != nil || json.Unmarshal(b, &v) != nil {
		requestError(w, errors.New("没有可恢复的配置"))
		return
	}
	if v.Config.DNS, e = cage.LoadDNSOptionsFile(filepath.Join(s.profile, previousDNSFile)); e != nil {
		requestError(w, errors.New("没有可恢复的配置"))
		return
	}
	// The saved configuration does not carry this switch; the preferences
	// saved with it do. Without it a restored switch is written back while
	// the environment keeps running with the other setting.
	v.Config.TLSClientHelloSplit = v.Preferences.TLSClientHelloSplit
	v.Config.CLIDisableTelemetry = v.Preferences.CLIDisableTelemetry
	v.Config.CLIDisableErrorReporting = v.Preferences.CLIDisableErrorReporting
	v.Config.CLIDisableGrowthBook = v.Preferences.CLIDisableGrowthBook
	v.Config.CLIDisableNonessentialTraffic = v.Preferences.CLIDisableNonessentialTraffic
	s.launchRequest(w, r, "restore", func() error {
		if err := s.apply(v, false); err != nil {
			return err
		}
		return s.startEnvironment(false)
	})
}
func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	if desktopclient.RequestInitiator(r) == desktopclient.JobInitiatorAgent && s.desktopOnboardingActive() {
		w.Header().Set("X-Cage-Recovery", desktopclient.AgentInitializationRecovery)
		http.Error(w, "桌面端正在进行首次引导，请先在 Cage 窗口完成引导；如需由 Agent 继续，请先调用 initialization.set 并传入 {\"action\":\"release\"}", http.StatusConflict)
		return
	}
	var request struct {
		guestInstallRequest
		// SetAsideAbandoned moves an environment of a no longer supported
		// system aside, unchanged, before a Debian environment is created.
		SetAsideAbandoned bool   `json:"set_aside_abandoned"`
		ResetDiskToken    string `json:"reset_disk_token"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &request) {
		return
	}
	input := request.guestInstallRequest
	rebuild := request.ResetDiskToken != ""
	if rebuild {
		if !s.hasTrustedView(r) || desktopclient.RequestConnection(r) != "local" || !desktopclient.EqualSecret(request.ResetDiskToken, hostCLIProof(s.token)) {
			http.Error(w, "请从本机 Cage 终端命令确认重建虚拟磁盘", http.StatusForbidden)
			return
		}
		if containerenv.Configured(s.profile) || request.SetAsideAbandoned || input.System != "" || input.GuestProfile != nil {
			http.Error(w, "只支持重建现有本机虚拟机", http.StatusConflict)
			return
		}
	}
	if input.GuestProfile != nil {
		if err := input.profileOptions().Validate(); err != nil {
			requestError(w, err)
			return
		}
	}
	if abandonedGuestSystem(input.System) {
		http.Error(w, abandonedGuestMessage(input.System), http.StatusConflict)
		return
	}
	if request.SetAsideAbandoned {
		s.startAfterSettingAside(w, r, input)
		return
	}
	pending, err := guestos.LoadInstallation(s.profile)
	if err != nil {
		http.Error(w, "客户机安装记录无法读取，请保留现有数据", http.StatusConflict)
		return
	}
	if pending != nil && !hostimage.IsLinux(pending.System) {
		http.Error(w, abandonedGuestMessage(pending.System), http.StatusConflict)
		return
	}
	if pending != nil && input.System != "" && pending.System != input.System {
		http.Error(w, "此环境已绑定所选 Linux 系统，请继续原安装", http.StatusConflict)
		return
	}
	if pending != nil {
		if rebuild {
			http.Error(w, "请先完成现有安装，再重建本机虚拟机", http.StatusConflict)
			return
		}
		input.System = pending.System
		s.beginGuestInstall(w, r, input)
		return
	}
	boundSystem, err := s.installedLinuxSystem()
	if abandoned := new(hostimage.AbandonedSystemError); errors.As(err, &abandoned) {
		http.Error(w, abandonedGuestMessage(abandoned.System), http.StatusConflict)
		return
	}
	if err != nil {
		requestError(w, err)
		return
	}
	if input.System != "" && input.System != boundSystem {
		http.Error(w, "当前环境无法启动所选客户机系统，请保留原环境并重新检查安装选择", http.StatusConflict)
		return
	}
	kind := "start"
	if rebuild {
		kind = "rebuild"
	}
	s.launchRequest(w, r, kind, func() error {
		if err := s.prepareGuestProfile(input.profileOptions()); err != nil {
			return err
		}
		if err := s.prepareEnvironment(); err != nil {
			return err
		}
		if rebuild {
			stateDir := filepath.Join(s.profile, "state")
			marker, err := os.Stat(filepath.Join(stateDir, ".agent-vm-base-version"))
			if err != nil || !marker.Mode().IsRegular() || !limaInstanceReady(filepath.Join(stateDir, "lima", vmname.Template)) {
				return errors.New("基础虚拟机尚未准备好，请先运行 cage setup")
			}
			if err := s.stopEnvironment(); err != nil {
				return err
			}
			return s.startEnvironmentDisk(true, true)
		}
		if s.vmRunning() {
			// The network recheck button starts an environment that runs but
			// is not ready, as with a browser controller stuck starting.
			if err := s.recoverBrowserControl(); err != nil {
				return err
			}
		}
		return s.hookStartEnv(true)
	})
}

// startAfterSettingAside is only offered in the Cage window, where the user
// confirmed that the old environment is moved aside.
func (s *Server) startAfterSettingAside(w http.ResponseWriter, r *http.Request, input guestInstallRequest) {
	if !s.hasTrustedView(r) || desktopclient.RequestInitiator(r) == desktopclient.JobInitiatorAgent || !s.localVMStorage() {
		http.Error(w, "请在本机 Cage 窗口确认保留旧 Ubuntu 环境并新建 Debian", http.StatusForbidden)
		return
	}
	if input.System != "" && input.System != guestos.Debian13 {
		http.Error(w, "新环境只提供 Debian 13", http.StatusConflict)
		return
	}
	if s.abandonedEnvironmentSystem() == "" {
		http.Error(w, "没有需要保留的旧 Ubuntu 环境", http.StatusConflict)
		return
	}
	s.launchRequest(w, r, "start", func() error {
		if _, err := s.setAsideAbandonedEnvironment(); err != nil {
			return err
		}
		if err := s.prepareGuestProfile(input.profileOptions()); err != nil {
			return err
		}
		if err := s.prepareEnvironment(); err != nil {
			return err
		}
		return s.hookStartEnv(true)
	})
}

func (s *Server) stop(w http.ResponseWriter, r *http.Request) {
	s.requestStop(w, r, false)
}

func (s *Server) requestStop(w http.ResponseWriter, r *http.Request, logout bool) {
	if err := s.requireStorageReady(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	initiator := desktopclient.RequestInitiator(r)
	for _, name := range []string{cage.InstanceName(s.profile, s.environmentDir()), vmname.Building} {
		if owner := cage.InstanceJobID(filepath.Join(s.profile, "state"), name); owner != "" {
			_ = cage.RequestJobStop(s.profile, owner)
		}
	}
	jobID := s.jobs.cancelRunningBy(initiator)
	if jobID != "" {
		_ = cage.RequestJobStop(s.profile, jobID)
	}
	_ = s.pauseNetworkNow("正在停止环境")
	kind := "stop"
	if logout {
		kind = "logout"
	}
	s.launchFrom(w, initiator, kind, s.stopEnvironment)
}
