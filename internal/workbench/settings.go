// Package workbench owns the trusted host UI; guest web content never runs in it.
package workbench

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/controlapi"
	"github.com/Lee-xeo/Claude-Cage/internal/desktopclient"
	"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"
	"github.com/Lee-xeo/Claude-Cage/internal/managedproxy"
	"github.com/Lee-xeo/Claude-Cage/internal/mobilelink"
	"github.com/Lee-xeo/Claude-Cage/internal/mounts"
	"github.com/Lee-xeo/Claude-Cage/internal/paths"
)

type Preferences = controlapi.Preferences

func locationOptions(p Preferences) exitpolicy.LookupOptions {
	return exitpolicy.LookupOptions{
		IPInfoFallback:      p.LocationIPInfoFallback,
		IP2LocationFallback: p.LocationIP2LocationFallback,
	}
}

const defaultBrowserHomeURL = "https://www.bing.com/"

func claudeTerminalCommand(p Preferences) string {
	if strings.TrimSpace(p.ClaudeTerminalCommand) == "" {
		return "claude"
	}
	return strings.TrimSpace(p.ClaudeTerminalCommand)
}

func browserHomeURL(p Preferences) string {
	if p.BrowserHomeURL == "" {
		return defaultBrowserHomeURL
	}
	return p.BrowserHomeURL
}

// The environment directory identifies the VM and stores download transfers.
// It is independent of project selection and never grants a project by itself.
func environmentWorkspace(profile string) string { return cage.EnvironmentDir(profile) }

func guestPath(path string) string { return paths.Guest(paths.Host(path)) }

func (s *Server) prepareEnvironment() error {
	record, err := cage.LoadEnvironmentRecord(s.profile)
	if err != nil {
		return err
	}
	s.mu.Lock()
	p := s.preferences
	s.mu.Unlock()
	path := environmentWorkspace(s.profile)
	// Promote an existing installation's VM once, preserving its disk and login state.
	if _, err := os.Stat(filepath.Join(s.profile, "environment.json")); os.IsNotExist(err) {
		previous := s.workspace()
		if previous != "" {
			if _, err := os.Stat(filepath.Join(s.profile, "state", "lima", cage.InstanceName(s.profile, previous), "lima.yaml")); err == nil {
				path = previous
			}
		}
	}
	// Keep the original naming input so an existing virtual disk is reused.
	// Project files remain at their original path; only transfers use this root.
	if path != cage.DefaultEnvironmentDir(s.profile) {
		if info, e := os.Stat(path); e == nil && !info.IsDir() {
			return errors.New("环境目录被文件占用，请保留原数据并恢复目录后重试")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		if record.IdentityDirectory == "" {
			record.IdentityDirectory = path
		}
		path = cage.DefaultEnvironmentDir(s.profile)
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	path, err = desktopclient.ValidateWorkspace(path, s.profile)
	if err != nil {
		return err
	}
	record.Directory = path
	if err = writePrivate(filepath.Join(s.profile, "environment.json"), record); err != nil {
		return err
	}
	if p.Workspace != "" && record.IdentityDirectory != "" && paths.Equal(paths.Host(p.Workspace), paths.Host(record.IdentityDirectory)) {
		// A private legacy directory cannot remain an authorized project.
		if _, err := desktopclient.ValidateWorkspace(p.Workspace, s.profile); err != nil {
			p.Workspace = ""
		}
	}
	if p.Workspace == "" {
		if saved, err := s.readSharedProjects(); err == nil {
			for _, candidate := range saved.Paths {
				if valid, err := desktopclient.ValidateWorkspace(candidate, s.profile); err == nil {
					p.Workspace = valid
					break
				}
			}
		}
	}
	if err := writePrivate(filepath.Join(s.profile, "workbench.json"), p); err != nil {
		return err
	}
	s.mu.Lock()
	s.preferences = p
	s.mu.Unlock()
	return nil
}

type Settings = controlapi.Settings
type Location struct {
	IP                       string                       `json:"ip"`
	Source                   string                       `json:"source,omitempty"`
	Country                  string                       `json:"country"`
	CountryCode              string                       `json:"country_code"`
	Region                   string                       `json:"region"`
	RegionCode               string                       `json:"region_code,omitempty"`
	SuggestedLocale          string                       `json:"suggested_locale,omitempty"`
	SuggestedBrowserLanguage string                       `json:"suggested_browser_language,omitempty"`
	City                     string                       `json:"city"`
	Timezone                 string                       `json:"timezone"`
	RetainedTimezone         string                       `json:"retained_timezone,omitempty"`
	CheckedAt                time.Time                    `json:"checked_at"`
	Network                  *exitpolicy.NetworkDetails   `json:"network,omitempty"`
	IPClassification         *exitpolicy.IPClassification `json:"ip_classification,omitempty"`
}
type savedProfile struct {
	Config      cage.Config `json:"config"`
	Preferences Preferences `json:"preferences"`
}

func writePrivate(path string, v any) error { return desktopclient.WritePrivate(path, v) }

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func settingsView(c cage.Config, p Preferences) Settings {
	if p.MobileRelay == mobilelink.OfficialRelay {
		p.MobileRelay = ""
	}
	p.BrowserHomeURL = browserHomeURL(p)
	p.ClaudeTerminalCommand = claudeTerminalCommand(p)
	return Settings{Preferences: p, DNSURL: c.DNSURL, DNSFallbackURLs: nonNil(c.DNS.FallbackURLs()), DNSPublicFallback: c.DNS.PublicFallback, DNSBootstrapURLs: nonNil(c.DNS.BootstrapURLs()), Timezone: c.Timezone, Locale: c.Locale, BrowserLanguage: c.BrowserLanguage, ExitPolicy: c.ExitPolicy.Normalized()}
}
func proposedSettings(input Settings, old cage.Config, profile string) (cage.Config, Preferences, error) {
	if input.ExitPolicy == (cage.ExitPolicy{}) {
		input.ExitPolicy = old.ExitPolicy
	}
	c := cage.Config{
		ProxyURL:                      old.ProxyURL,
		ProxyRevision:                 old.ProxyRevision,
		DNSURL:                        input.DNSURL,
		DNS:                           cage.NewDNSOptions(input.DNSFallbackURLs, input.DNSBootstrapURLs, input.DNSPublicFallback),
		TLSClientHelloSplit:           input.TLSClientHelloSplit,
		CLIDisableTelemetry:           input.CLIDisableTelemetry,
		CLIDisableErrorReporting:      input.CLIDisableErrorReporting,
		CLIDisableGrowthBook:          input.CLIDisableGrowthBook,
		CLIDisableNonessentialTraffic: input.CLIDisableNonessentialTraffic,
		Timezone:                      input.Timezone,
		Locale:                        input.Locale,
		BrowserLanguage:               input.BrowserLanguage,
		ExitPolicy:                    input.ExitPolicy.Normalized(),
	}
	if err := c.Validate(); err != nil {
		return c, input.Preferences, err
	}
	if input.Keyboard != "mac" && input.Keyboard != "native" {
		return c, input.Preferences, errors.New("请选择 Mac 或原生 Linux 按键习惯")
	}
	if input.DebianMirror != "" && !cage.ValidDebianMirror(input.DebianMirror) {
		return c, input.Preferences, errors.New("Debian 软件源只能选择官方源优先、指定国内镜像优先或固定官方源")
	}
	p := input.Preferences
	p.MobileRelay = strings.TrimSuffix(strings.TrimSpace(p.MobileRelay), "/")
	if p.MobileRelay != "" && (!strings.HasPrefix(p.MobileRelay, "https://") || !mobilelink.ValidRelayOrigin(p.MobileRelay)) {
		return c, p, errors.New("中继地址须为 HTTPS 地址，只包含主机和可选端口")
	}
	if len(p.ClaudeTerminalCommand) > 4096 || strings.ContainsAny(p.ClaudeTerminalCommand, "\x00\r\n") {
		return c, p, errors.New("Claude 终端命令必须为一行，且不超过 4096 字节")
	}
	p.ClaudeTerminalCommand = claudeTerminalCommand(p)
	egress, egressErr := managedproxy.NormalizeEgressInterface(p.EgressInterface)
	if egressErr != nil {
		return c, p, egressErr
	}
	p.EgressInterface = egress
	p.BrowserHomeURL = strings.TrimSpace(browserHomeURL(p))
	home, e := url.Parse(p.BrowserHomeURL)
	if e != nil || home == nil || (home.Scheme != "https" && home.Scheme != "http") || home.Hostname() == "" || home.User != nil {
		return c, p, errors.New("浏览器默认网站必须是完整的 HTTP 或 HTTPS 网址，且不能包含用户名或密码")
	}
	if p.Workspace != "" {
		workspace, err := desktopclient.ValidateWorkspace(p.Workspace, profile)
		if err != nil {
			return c, p, err
		}
		p.Workspace = workspace
	}
	return c, p, nil
}

// sameEnvironmentConfig compares fields whose changes require restarting or
// re-validating the environment, ignoring hot-applied CLI telemetry switches.
func sameEnvironmentConfig(a, b cage.Config) bool {
	a.CLIDisableTelemetry, b.CLIDisableTelemetry = false, false
	a.CLIDisableErrorReporting, b.CLIDisableErrorReporting = false, false
	a.CLIDisableGrowthBook, b.CLIDisableGrowthBook = false, false
	a.CLIDisableNonessentialTraffic, b.CLIDisableNonessentialTraffic = false, false
	return a == b
}

func cliTelemetryPreferencesChanged(a, b Preferences) bool {
	return a.CLIDisableTelemetry != b.CLIDisableTelemetry ||
		a.CLIDisableErrorReporting != b.CLIDisableErrorReporting ||
		a.CLIDisableGrowthBook != b.CLIDisableGrowthBook ||
		a.CLIDisableNonessentialTraffic != b.CLIDisableNonessentialTraffic
}

func cliTelemetryConfig(p Preferences) cage.Config {
	return cage.Config{
		CLIDisableTelemetry:           p.CLIDisableTelemetry,
		CLIDisableErrorReporting:      p.CLIDisableErrorReporting,
		CLIDisableGrowthBook:          p.CLIDisableGrowthBook,
		CLIDisableNonessentialTraffic: p.CLIDisableNonessentialTraffic,
	}
}

// mountableEnvironmentDir refuses an environment directory Lima cannot share
// with the guest. The CLI refuses it too, but only when it starts the VM after
// setup, and its reason never reaches the window. The directory follows the
// configuration directory, so a Windows account name with a space is enough.
func mountableEnvironmentDir(dir string) error {
	why, bad := mounts.Unmountable(paths.Host(dir))
	if !bad {
		return nil
	}
	reason := "Lima 无法把它共享进环境（" + why + "）"
	if strings.HasPrefix(why, "contains whitespace") {
		reason = "路径含有空格，Lima 无法把它共享进环境"
	}
	return errors.New("Cage 的内部传输目录 " + dir + " " + reason + "。该目录位于 Cage 配置目录旁，用户目录含空格（例如 Windows 账户名含空格）时就会出现。请把 Cage 配置目录移到不含空格的路径后再启动，步骤见故障排查文档“用户目录含空格时环境无法启动”。")
}

// probeLocation uses the same fail-closed transport as the VM. No host resolver,
// environment proxy, or direct fallback participates, including redirects.
func probeLocation(ctx context.Context, c cage.Config, options exitpolicy.LookupOptions) (Location, error) {
	ip, err := cage.ProbeExitIP(ctx, c)
	if err != nil {
		return Location{}, err
	}
	if state, message := exitpolicy.CheckExitCountry(ip, nil); state == cage.CheckFailed {
		return Location{IP: ip, CheckedAt: time.Now()}, errors.New(message)
	}
	loc, err := probeLocationForIP(ctx, c, ip, options)
	if err != nil {
		return Location{IP: ip, CheckedAt: time.Now()}, err
	}
	observed := loc.exitLocation()
	if state, message := exitpolicy.CheckExitCountry(ip, &observed); state != cage.CheckPassed {
		return loc, errors.New(message)
	}
	return loc, nil
}

// All exit modes need country evidence. Manual locale settings only control
// whether the observed timezone/language is applied to the environment.
var probeEnvironmentLocation = func(ctx context.Context, c cage.Config, p Preferences) (Location, error) {
	return probeLocation(ctx, c, locationOptions(p))
}

func (l Location) exitLocation() cage.ExitLocation {
	return cage.ExitLocation{IP: l.IP, CountryCode: l.CountryCode, Region: l.Region, City: l.City}
}

func probeLocationForIP(ctx context.Context, c cage.Config, ip string, options exitpolicy.LookupOptions) (Location, error) {
	address := net.ParseIP(ip)
	if address == nil {
		return Location{}, errors.New("出口地址无效")
	}
	e, err := cage.NewEgress(c)
	if err != nil {
		return Location{}, err
	}
	transport := &http.Transport{Proxy: nil, DialContext: e.DialContext, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	return lookupLocation(ctx, client, address, options)
}
