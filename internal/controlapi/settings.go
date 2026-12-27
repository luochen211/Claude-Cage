// Package controlapi defines the JSON contracts shared by workload handlers
// and the desktop and command-line clients. It has no workload runtime.
package controlapi

import "github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"

type Preferences struct {
	TransferAllowUnclean bool `json:"transfer_allow_unclean"`
	BalancedDisplay      bool `json:"balanced_display"`
	ProjectFileCache     bool `json:"project_file_cache"`
	// HostTools lets Claude in the environment run commands on this computer.
	HostTools bool `json:"host_tools,omitempty"`
	// HostPluginsOff names the plugins the user turned off, separated by
	// commas; "commands" is the built-in one. One string keeps preferences
	// comparable.
	HostPluginsOff        string `json:"host_plugins_off,omitempty"`
	MobileRelay           string `json:"mobile_relay,omitempty"`
	Workspace             string `json:"workspace"`
	BrowserEngine         string `json:"browser_engine,omitempty"`
	BrowserHomeURL        string `json:"browser_home_url"`
	ClaudeTerminalCommand string `json:"claude_terminal_command"`
	Keyboard              string `json:"keyboard"`
	Clock12Hour           bool   `json:"clock_12_hour"`
	AutoTimezone          bool   `json:"auto_timezone"`
	AutoLanguage          bool   `json:"auto_language"`
	// DebianMirror is the APT source policy for Debian guests, chosen in the
	// install dialog after measuring the sources through the proxy. Empty
	// keeps the guest default ("auto": official first); "nju" or "ustc" puts
	// that mirror first.
	DebianMirror string `json:"debian_mirror,omitempty"`
	// InstallTLS12Compat caps curl at TLS 1.2 during guest installation and
	// tool downloads for proxies that drop curl's TLS 1.3 ClientHello. Off by
	// default; does not affect normal browsing or API connections.
	InstallTLS12Compat bool `json:"install_tls12_compat,omitempty"`
	// TLSClientHelloSplit splits large (>1000 byte) TLS ClientHello records
	// across two writes with a short gap on outbound proxy tunnels, keeping
	// full TLS 1.3 / post-quantum handshakes intact for proxy chains that drop
	// large initial writes with EOF. Off by default.
	TLSClientHelloSplit bool `json:"tls_client_hello_split,omitempty"`
	// LocationIPInfoFallback lets ipinfo.io receive the measured exit IP
	// after the five default location providers all fail. Off by default; its
	// answer counts at country level only.
	LocationIPInfoFallback bool `json:"location_ipinfo_fallback,omitempty"`
	// The IP2Location service requires separate opt-in, even if ipinfo.io
	// was already enabled. It does not supply a usable time zone.
	LocationIP2LocationFallback bool `json:"location_ip2location_fallback,omitempty"`
	// AutoDismissHostTerminals closes the workbench tab of a Claude terminal
	// started from a host terminal once its process exits normally. Off by
	// default; a stop, disconnect or lock keeps the ended tab listed.
	AutoDismissHostTerminals bool `json:"auto_dismiss_host_terminals,omitempty"`
	// CLIDisableTelemetry exports DISABLE_TELEMETRY=1 for Claude Code CLI in
	// the guest. Off by default; enabling it may affect Remote Control.
	CLIDisableTelemetry bool `json:"cli_disable_telemetry,omitempty"`
	// CLIDisableErrorReporting exports DISABLE_ERROR_REPORTING=1 for Claude
	// Code CLI in the guest. Off by default.
	CLIDisableErrorReporting bool `json:"cli_disable_error_reporting,omitempty"`
	// CLIDisableGrowthBook exports DISABLE_GROWTHBOOK=1 for Claude Code CLI in
	// the guest. Off by default.
	CLIDisableGrowthBook bool `json:"cli_disable_growthbook,omitempty"`
	// CLIDisableNonessentialTraffic exports
	// CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 for Claude Code CLI in the
	// guest, also disabling automatic updates and feedback. Off by default.
	CLIDisableNonessentialTraffic bool `json:"cli_disable_nonessential_traffic,omitempty"`
	// EgressInterface is the host NIC the proxy core binds to. Empty means
	// automatic selection. Save the picker's selection, which is the
	// interface name plus a local identity check for tunnels only.
	EgressInterface string `json:"egress_interface"`
}

type Settings struct {
	Preferences
	DNSURL string `json:"dns_url"`
	// Backup DoH endpoints tried through the selected proxy after dns_url,
	// the opt-in second public provider, and numeric DoH endpoints that
	// resolve proxy server names on the host network.
	DNSFallbackURLs   []string          `json:"dns_fallback_urls"`
	DNSPublicFallback bool              `json:"dns_public_fallback"`
	DNSBootstrapURLs  []string          `json:"dns_bootstrap_urls"`
	Timezone          string            `json:"timezone"`
	Locale            string            `json:"locale"`
	BrowserLanguage   string            `json:"browser_language"`
	ExitPolicy        exitpolicy.Policy `json:"exit_policy"`
}

type AppearanceFonts struct {
	UI   string `json:"ui" toml:"ui"`
	Code string `json:"code" toml:"code"`
}

type AppearanceTheme struct {
	Preset        string            `json:"preset"`
	Accent        string            `json:"accent" toml:"accent"`
	Surface       string            `json:"surface" toml:"surface"`
	Ink           string            `json:"ink" toml:"ink"`
	Contrast      int               `json:"contrast" toml:"contrast"`
	OpaqueWindows bool              `json:"opaqueWindows" toml:"opaqueWindows"`
	Fonts         AppearanceFonts   `json:"fonts" toml:"fonts"`
	Colors        map[string]string `json:"colors,omitempty"`
	Terminal      map[string]string `json:"terminal,omitempty"`
}

type SavedAppearanceTheme struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Light AppearanceTheme `json:"lightTheme"`
	Dark  AppearanceTheme `json:"darkTheme"`
}

type Appearance struct {
	CustomThemes      []SavedAppearanceTheme `json:"customThemes,omitempty"`
	Mode              string                 `json:"mode"`
	Light             AppearanceTheme        `json:"lightTheme"`
	Dark              AppearanceTheme        `json:"darkTheme"`
	UIFontSize        int                    `json:"uiFontSize"`
	CodeFontSize      int                    `json:"codeFontSize"`
	PointerCursors    bool                   `json:"pointerCursors"`
	FontSmoothing     bool                   `json:"fontSmoothing"`
	ReducedMotion     string                 `json:"reducedMotion"`
	SyncGuestTheme    bool                   `json:"syncGuestTheme"`
	BlurStatusNetwork bool                   `json:"blurStatusNetwork"`
}
