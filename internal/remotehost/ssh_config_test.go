package remotehost

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestSSHConfigAliasesDefaultsAndLocalAgent(t *testing.T) {
	socket := "/tmp/agent with spaces.sock"
	if runtime.GOOS == "windows" {
		socket = `\\.\pipe\custom-agent`
	}
	config := "\ufeff# test\r\n" + `Host dev prod !blocked *.example
  HostName="%h.example.com" # comment
  User "remote user"
  Port = 2222
  IdentityFile "C:\Users\person\.ssh\DO_NOT_COPY"
  UseKeychain yes
  IdentityAgent " ` + socket + ` "
Host DEV
  Port 9999
Host * !prod
  User fallback
  Port 2022
Host prod
  User later
Host ipv6
  HostName ::1
Host *
  User default
  UseKeychain no
`
	p, err := parseSSHConfig(strings.NewReader(config), "local")
	if err != nil || len(p.Hosts) != 3 || len(p.Skipped) != 0 {
		t.Fatalf("preview = %+v, %v", p, err)
	}
	for _, h := range p.Hosts[:2] {
		if h.Port != 2222 || h.User != "remote user" || h.Host != h.Name+".example.com" || h.Auth.Kind != "agent" || h.Auth.IdentityFile != "" || h.Auth.AgentSocket != socket || h.ID != "" || h.HostKey != nil {
			t.Fatalf("imported wrong metadata: %+v", h)
		}
	}
	if h := p.Hosts[2]; h.Host != "::1" || h.User != "fallback" || h.Port != 2022 {
		t.Fatalf("defaults = %+v", h)
	}
	encoded, _ := json.Marshal(p)
	if strings.Contains(string(encoded), "DO_NOT_COPY") || len(p.Revision) != 64 {
		t.Fatalf("preview leaked config or has no revision: %s", encoded)
	}
	again, _ := parseSSHConfig(strings.NewReader(config), "local")
	changed, _ := parseSSHConfig(strings.NewReader(config+"# change\n"), "local")
	changedUser, _ := parseSSHConfig(strings.NewReader(config), "other")
	if p.Revision != again.Revision || p.Revision == changed.Revision || p.Revision == changedUser.Revision {
		t.Fatal("preview revision does not track the file and default username")
	}
}

func TestSSHConfigFirstValueAndNegatedWildcard(t *testing.T) {
	p, err := parseSSHConfig(strings.NewReader(`User global
Host a* !ab
  Port 2200
Host ab ac
  User late
Host ab
  HostName target.example
`), "local")
	if err != nil || len(p.Hosts) != 2 || p.Hosts[0].User != "global" || p.Hosts[0].Port != 22 || p.Hosts[1].Port != 2200 {
		t.Fatalf("first values/negation: %+v %v", p, err)
	}
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{{"A?*", "abc", true}, {"[ab]", "a", false}, {"a*b*c", "axybzbc", true}, {"a*b", "ac", false}} {
		if sshHostMatch(tc.pattern, tc.name) != tc.want {
			t.Errorf("pattern %q name %q", tc.pattern, tc.name)
		}
	}
}

func TestSSHConfigNeverExecutesOrReadsReferencedFiles(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	for _, config := range []string{
		"Match exec \"touch " + marker + "\"\n User bad\nHost a\n User me\n",
		"Include \"" + marker + "\"\nHost a\n User me\n",
	} {
		p, err := parseSSHConfig(strings.NewReader(config), "local")
		if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "a" || p.Hosts[0].User != "me" {
			t.Fatalf("unsafe/dynamic config = %+v, %v", p, err)
		}
		encoded, _ := json.Marshal(p)
		if strings.Contains(string(encoded), marker) {
			t.Fatalf("preview leaked referenced path/command: %s", encoded)
		}
	}
	p, err := parseSSHConfig(strings.NewReader("Host a\n User me\nInclude \""+marker+"\"\nHost safe\n User me\n"), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "a" {
		t.Fatalf("Host-scoped Include = %+v, %v", p, err)
	}
	if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), marker) {
		t.Fatalf("Host-scoped Include leaked path: %s", encoded)
	}
	p, err = parseSSHConfig(strings.NewReader("Host safe\n IdentityFile \""+marker+"\"\n"), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Auth.IdentityFile != "" {
		t.Fatalf("IdentityFile was required/read: %+v %v", p, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("referenced command/file was touched")
	}
}

func TestSSHConfigSkipsUnsupportedRoutesAndAuthentication(t *testing.T) {
	for _, option := range []string{
		"ProxyCommand arbitrary-command SECRET", "ProxyJump jump", "CanonicalizeHostname yes",
		"IdentitiesOnly invalid", "IdentitiesOnly yes no", "IdentityAgent none", `IdentityAgent ""`, `IdentityAgent \\server\pipe\agent`,
		"IdentityAgent ${SSH_AUTH_SOCK}", "HostName %n.example", "HostName ${TARGET}",
		"Port 0", "Port 65536", "Port nope", "Port 22 23", "CertificateFile key-cert.pub",
		"Hostname a..b", "RemoteCommand command SECRET", "PKCS11Provider library",
		"PubkeyAuthentication NO", "PreferredAuthentications password,keyboard-interactive",
		"AddressFamily inet6", "IdentityAgent /tmp/%h.sock", "IdentityAgent /tmp/${AGENT}/sock",
	} {
		p, err := parseSSHConfig(strings.NewReader("Host bad\n "+option+"\nHost safe\n"), "local")
		if err != nil || len(p.Skipped) != 1 || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" {
			t.Errorf("%s: %+v %v", option, p, err)
		}
		encoded, _ := json.Marshal(p)
		if strings.Contains(string(encoded), "SECRET") {
			t.Fatal("skipped reason exposed directive values")
		}
	}
}

func TestSSHConfigCommonDefaultsAndUnknownOptionReason(t *testing.T) {
	config := `Host " dev " dev
 HostName " %h.example "
 User " remote "
 Port " 2222 "
 ProxyCommand NONE
 ProxyJump NoNe
 CanonicalizeHostname No
 IdentitiesOnly nO
Host custom
 UnknownFirst SECRET_VALUE
 UnknownSecond SECOND_SECRET
Host *
 ConnectTimeout 10
 PubkeyAuthentication YES
 PreferredAuthentications PUBLICKEY,password
 ControlMaster auto
 ControlPath ~/.ssh/%C
 ControlPersist 5m
 UpdateHostKeys ask
 AddressFamily AnY
 CheckHostIP yes
 IgnoreUnknown UnknownFirst,UnknownSecond
`
	preview, err := parseSSHConfig(strings.NewReader(config), "local")
	if err != nil || len(preview.Hosts) != 1 || len(preview.Skipped) != 1 {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	host := preview.Hosts[0]
	if host.Name != "dev" || host.Host != "dev.example" || host.User != "remote" || host.Port != 2222 || host.Platform != "linux" || host.Executable != "cage" {
		t.Fatalf("preview did not return normalized fields: %+v", host)
	}
	reason := preview.Skipped[0].Reason
	if !strings.Contains(reason, "unknownfirst") || strings.Contains(strings.ToLower(reason), "secret") {
		t.Fatalf("unknown directive reason = %q", reason)
	}
}

func TestSSHConfigMalformedAndBoundedInput(t *testing.T) {
	for _, config := range []string{"Host \"open", "Host", "Host a\nUser\n", "Host a\nUser b\x00", string([]byte{0xff}), strings.Repeat("#", 65537), strings.Repeat("x", (1<<20)+1)} {
		if _, err := parseSSHConfig(strings.NewReader(config), "local"); err == nil {
			t.Errorf("accepted malformed config of length %d", len(config))
		}
	}
	var config strings.Builder
	for i := 0; i < 101; i++ {
		config.WriteString("Host " + newID() + "\n")
	}
	if _, err := parseSSHConfig(strings.NewReader(config.String()), "local"); err == nil {
		t.Fatal("unbounded alias enumeration")
	}
	for _, config := range []string{"Host " + strings.Repeat("* ", 129), "Host " + strings.Repeat("a", 254), strings.Repeat("User me\n", 8193)} {
		if _, err := parseSSHConfig(strings.NewReader(config), "local"); err == nil {
			t.Fatal("accepted excessive patterns/directives")
		}
	}
	p, err := parseSSHConfig(strings.NewReader("# empty\nHost *\n User me\n"), "local")
	if err != nil || len(p.Hosts) != 0 || p.Hosts == nil || p.Skipped == nil {
		t.Fatalf("empty config = %+v %v", p, err)
	}
}

func TestImportSSHHostsIsAtomicIdempotentAndPreservesPins(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	p := HostProfile{Name: "saved", Host: "saved.example", User: "me", Auth: AuthConfig{Kind: "agent"}, HostKey: &HostKey{Algorithm: "ssh-ed25519", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}}
	saved, err := store.Upsert(p)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "remote-hosts.json"))
	candidate := HostProfile{Name: " new ", Host: " new.example ", User: " me ", Auth: AuthConfig{Kind: "agent"}}
	bad := candidate
	bad.Auth = AuthConfig{Kind: "key_file", IdentityFile: filepath.Join(dir, "never-read")}
	rejected := []HostProfile{candidate, bad}
	if _, err := store.ImportSSHHosts(rejected); err == nil {
		t.Fatal("accepted key-file import")
	}
	if rejected[0] != candidate || rejected[1] != bad {
		t.Fatal("rejected import modified input")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "remote-hosts.json"))
	if string(before) != string(after) {
		t.Fatal("invalid batch partially wrote store")
	}
	duplicate := p
	duplicate.ID = ""
	duplicate.HostKey = nil
	input := []HostProfile{duplicate, candidate, candidate}
	added, err := store.ImportSSHHosts(input)
	if err != nil || len(added) != 1 {
		t.Fatalf("import = %+v %v", added, err)
	}
	if !slices.Equal(input, []HostProfile{duplicate, candidate, candidate}) || added[0].Name != "new" || added[0].Host != "new.example" || added[0].User != "me" {
		t.Fatalf("import modified input or did not normalize its result: input=%+v added=%+v", input, added)
	}
	again, err := store.ImportSSHHosts([]HostProfile{candidate})
	if err != nil || len(again) != 0 {
		t.Fatalf("repeat = %+v %v", again, err)
	}
	retained, _ := store.Get(saved.ID)
	if retained.HostKey == nil || *retained.HostKey != *saved.HostKey {
		t.Fatal("existing host pin was changed")
	}
	for i := 0; i < 98; i++ {
		c := candidate
		c.Name = newID()
		c.Host = c.Name + ".example"
		if _, err := store.Upsert(c); err != nil {
			t.Fatal(err)
		}
	}
	before, _ = os.ReadFile(filepath.Join(dir, "remote-hosts.json"))
	candidate.Name = "overflow"
	candidate.Host = "overflow.example"
	if _, err := store.ImportSSHHosts([]HostProfile{candidate}); err == nil {
		t.Fatal("store quota exceeded")
	}
	after, _ = os.ReadFile(filepath.Join(dir, "remote-hosts.json"))
	if string(before) != string(after) {
		t.Fatal("quota failure changed existing store")
	}
}

func TestSSHConfigIncludeMatchIdentitiesOnlyAndTildeAgent(t *testing.T) {
	home := "/Users/alice"
	if runtime.GOOS != "windows" {
		t.Setenv("HOME", home)
	}
	agentLine := ""
	wantSocket := ""
	if runtime.GOOS != "windows" {
		agentLine = `  IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"` + "\n"
		wantSocket = home + "/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
	}
	config := `Include ~/.lima/*/ssh.config
Include ~/.orbstack/ssh/config

Match exec "false"
  User wrong-match-user
  ProxyCommand bad-proxy

Host prod
  HostName prod.example.com
  User deploy
  IdentityFile ~/.ssh/id_prod

Host fallback-user
  HostName fallback.example.com
  IdentitiesOnly yes

Host *
  IdentitiesOnly yes
` + agentLine
	p, err := parseSSHConfig(strings.NewReader(config), "local")
	if err != nil {
		t.Fatalf("parseSSHConfig failed: %v", err)
	}
	if len(p.Hosts) != 2 || len(p.Skipped) != 0 {
		t.Fatalf("preview = %+v", p)
	}
	h := p.Hosts[0]
	if h.Name != "prod" || h.Host != "prod.example.com" || h.User != "deploy" || h.Port != 22 || h.Auth.Kind != "agent" || h.Auth.IdentityFile != "" || h.Auth.AgentSocket != wantSocket {
		t.Fatalf("imported host = %+v, want socket %q", h, wantSocket)
	}
	if h2 := p.Hosts[1]; h2.Name != "fallback-user" || h2.User != "local" || h2.Auth.AgentSocket != wantSocket {
		t.Fatalf("Match block leaked into subsequent host: %+v", h2)
	}

	if got, ok := expandSSHHomePath("windows", "~/agent.sock"); !ok || got != "~/agent.sock" || validAgentSocket("windows", got) {
		t.Fatalf("windows should not expand or accept tilde: %q, %v", got, ok)
	}
	if runtime.GOOS != "windows" {
		t.Setenv("HOME", home+"/")
		if got, ok := expandSSHHomePath(runtime.GOOS, "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"); !ok || got != wantSocket {
			t.Fatalf("trailing-slash HOME expansion = %q, %v; want %q", got, ok, wantSocket)
		}
		for _, badAgent := range []string{
			"~/../bob/agent.sock",
			"~/a/../b.sock",
			"~/a/../../bob/agent.sock",
			"~/foo/",
			"~/",
			"~/.",
			"~bob/agent.sock",
			"~/" + strings.Repeat("a", 100) + ".sock",
		} {
			bad, err := parseSSHConfig(strings.NewReader("Host bad\n IdentityAgent \""+badAgent+"\"\nHost ok\n"), "local")
			if err != nil || len(bad.Skipped) != 1 || len(bad.Hosts) != 1 || bad.Hosts[0].Name != "ok" {
				t.Errorf("IdentityAgent %q: %+v, %v", badAgent, bad, err)
			}
		}
		for _, badHome := range []string{"", "relative/home", "/Users/alice/../bob"} {
			t.Setenv("HOME", badHome)
			bad, err := parseSSHConfig(strings.NewReader("Host bad\n IdentityAgent ~/.ssh/agent.sock\nHost ok\n"), "local")
			if err != nil || len(bad.Skipped) != 1 || len(bad.Hosts) != 1 || bad.Hosts[0].Name != "ok" {
				t.Errorf("HOME=%q: %+v, %v", badHome, bad, err)
			}
		}
	}
}

func TestSSHConfigHostScopedIncludeAndStaticMatchOverridesSkipped(t *testing.T) {
	// Include inside a Host block must skip affected aliases without leaking the path.
	p, err := parseSSHConfig(strings.NewReader(`Include ~/.orbstack/ssh/config
Host prod
  Include ~/.ssh/SECRET_PROXY.conf
  HostName prod.example.com
  User deploy
Host safe
  HostName safe.example.com
  User alice
`), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "prod" {
		t.Fatalf("Host-scoped Include = %+v, %v", p, err)
	}
	if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), "SECRET_PROXY") {
		t.Fatalf("Host-scoped Include leaked path: %s", encoded)
	}

	// Static Match host / originalhost with route or target overrides skips only matching hosts.
	p, err = parseSSHConfig(strings.NewReader(`Host internal
  HostName internal.example.com
  User alice
Host prod
  HostName prod.example.com
  User default-user
Host safe
  HostName safe.example.com
  User alice
Match host internal.example.com
  ProxyJump bastion
Match originalhost prod
  User real-user
Match all
  ServerAliveInterval 60
  IdentitiesOnly yes
`), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 2 {
		t.Fatalf("static Match host/originalhost = %+v, %v", p, err)
	}
	if p.Skipped[0].Name != "internal" || p.Skipped[1].Name != "prod" {
		t.Fatalf("unexpected skipped hosts = %+v", p.Skipped)
	}

	// Static Match all with ProxyCommand skips every host.
	p, err = parseSSHConfig(strings.NewReader(`Host a
  HostName a.example.com
Host b
  HostName b.example.com
Match all
  ProxyCommand ssh -W %h:%p SECRET_BASTION
`), "local")
	if err != nil || len(p.Hosts) != 0 || len(p.Skipped) != 2 {
		t.Fatalf("Match all ProxyCommand = %+v, %v", p, err)
	}
	if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), "SECRET_BASTION") {
		t.Fatalf("Match all leaked ProxyCommand value: %s", encoded)
	}
}

func TestSSHConfigStaticMatchIncludeSkipped(t *testing.T) {
	// Match all + Include skips all hosts without leaking included path.
	p, err := parseSSHConfig(strings.NewReader(`Match all
  Include ~/.ssh/SECRET_ALL.conf
Host a
  HostName a.example.com
Host b
  HostName b.example.com
`), "local")
	if err != nil || len(p.Hosts) != 0 || len(p.Skipped) != 2 {
		t.Fatalf("Match all + Include = %+v, %v", p, err)
	}
	if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), "SECRET_ALL") {
		t.Fatalf("Match all + Include leaked path: %s", encoded)
	}

	// Match host <x> + Include skips only matching host and keeps safe host.
	p, err = parseSSHConfig(strings.NewReader(`Host prod
  HostName prod.example.com
  User deploy
Host safe
  HostName safe.example.com
  User alice
Match host prod.example.com
  Include ~/.ssh/SECRET_HOST.conf
`), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "prod" {
		t.Fatalf("Match host + Include = %+v, %v", p, err)
	}
	if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), "SECRET_HOST") {
		t.Fatalf("Match host + Include leaked path: %s", encoded)
	}

	// Match originalhost <x> + Include skips only matching alias.
	p, err = parseSSHConfig(strings.NewReader(`Host prod
  HostName 10.0.1.5
Host safe
  HostName 10.0.1.6
Match originalhost prod
  Include ~/.ssh/SECRET_ORIG.conf
`), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "prod" {
		t.Fatalf("Match originalhost + Include = %+v, %v", p, err)
	}
	if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), "SECRET_ORIG") {
		t.Fatalf("Match originalhost + Include leaked path: %s", encoded)
	}
}

func TestSSHConfigMatchHostVsOriginalHostAndNegation(t *testing.T) {
	// Match host evaluates against resolved HostName (after %h expansion),
	// whereas Match originalhost evaluates against alias.
	p, err := parseSSHConfig(strings.NewReader(`Host api
  HostName %h.corp.internal
Host bastion
  HostName bastion.corp.internal
Host app
  HostName 10.0.1.5
Host direct
  HostName direct.example.com
Match host *.corp.internal,!bastion.corp.internal
  ProxyJump bastion
Match host 10.0.*
  ProxyJump jump
Match host direct
  ProxyJump should-not-match-hostname
Match originalhost direct.example.com
  ProxyJump should-not-match-alias
`), "local")
	if err != nil {
		t.Fatalf("parseSSHConfig failed: %v", err)
	}
	if len(p.Hosts) != 2 || p.Hosts[0].Name != "bastion" || p.Hosts[1].Name != "direct" {
		t.Fatalf("expected bastion and direct imported, got hosts=%+v skipped=%+v", p.Hosts, p.Skipped)
	}
	if len(p.Skipped) != 2 || p.Skipped[0].Name != "api" || p.Skipped[1].Name != "app" {
		t.Fatalf("expected api and app skipped, got skipped=%+v", p.Skipped)
	}

	// Match host=<pattern>, Match originalhost=<pattern>, Match !host, Match !host=<pattern>, Match !originalhost, and !pattern inside !host.
	for _, tc := range []struct {
		name        string
		matchLine   string
		wantHosts   []string
		wantSkipped []string
	}{
		{
			name:        "host equals syntax",
			matchLine:   "Match host=prod.example.com",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
		{
			name:        "originalhost equals syntax",
			matchLine:   "Match originalhost=prod",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
		{
			name:        "negated host criterion",
			matchLine:   "Match !host safe.example.com",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
		{
			name:        "negated host equals syntax",
			matchLine:   "Match !host=safe.example.com",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
		{
			name:        "negated originalhost criterion",
			matchLine:   "Match !originalhost safe",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
		{
			name:        "negated pattern inside originalhost",
			matchLine:   "Match originalhost *,!safe",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
		{
			name:        "negated criterion with negated pattern",
			matchLine:   "Match !host *,!prod.example.com",
			wantHosts:   []string{"safe"},
			wantSkipped: []string{"prod"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := "Host prod\n  HostName prod.example.com\nHost safe\n  HostName safe.example.com\n" + tc.matchLine + "\n  ProxyJump bastion\n"
			got, err := parseSSHConfig(strings.NewReader(cfg), "local")
			if err != nil {
				t.Fatalf("parseSSHConfig failed: %v", err)
			}
			var gotHosts, gotSkipped []string
			for _, h := range got.Hosts {
				gotHosts = append(gotHosts, h.Name)
			}
			for _, s := range got.Skipped {
				gotSkipped = append(gotSkipped, s.Name)
			}
			if !slices.Equal(gotHosts, tc.wantHosts) || !slices.Equal(gotSkipped, tc.wantSkipped) {
				t.Fatalf("got hosts=%v skipped=%v, want hosts=%v skipped=%v", gotHosts, gotSkipped, tc.wantHosts, tc.wantSkipped)
			}
		})
	}
}

func TestSSHConfigMatchCombinedCriteria(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	for _, tc := range []struct {
		name      string
		matchLine string
	}{
		{"host + user", "Match host prod.example.com user deploy"},
		{"host + localuser", "Match host prod.example.com localuser alice"},
		{"host + tagged", "Match host prod.example.com tagged corp"},
		{"host + exec", `Match host prod.example.com exec "touch ` + marker + `"`},
		{"host + all", "Match host prod.example.com all"},
		{"user + host", "Match user deploy host prod.example.com"},
		{"user=deploy + host=prod", "Match user=deploy host=prod.example.com"},
		{"exec + originalhost", `Match exec "touch ` + marker + `" originalhost prod`},
		{"user with arg named host + originalhost", "Match user host originalhost prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := "Host prod\n  HostName prod.example.com\n  User deploy\nHost safe\n  HostName safe.example.com\n  User alice\n" + tc.matchLine + "\n  ProxyJump bastion\n"
			p, err := parseSSHConfig(strings.NewReader(cfg), "local")
			if err != nil {
				t.Fatalf("parseSSHConfig failed: %v", err)
			}
			if len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "prod" {
				t.Fatalf("%s: got hosts=%+v skipped=%+v", tc.name, p.Hosts, p.Skipped)
			}
			if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), marker) {
				t.Fatalf("%s leaked exec command: %s", tc.name, encoded)
			}
		})
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("Match exec command was executed")
	}
}

func TestSSHConfigMatchLimits(t *testing.T) {
	assertLimitError := func(t *testing.T, err error, label string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected ssh_config_limit error, got nil", label)
		}
		var rerr *Error
		if !errors.As(err, &rerr) || rerr.Code != "ssh_config_limit" {
			t.Fatalf("%s: expected ssh_config_limit error, got %v", label, err)
		}
	}

	// Single pattern length: 253 allowed, 254 rejected.
	if _, err := parseSSHConfig(strings.NewReader("Match host "+strings.Repeat("a", 253)+"\n  ProxyJump b\nHost ok\n"), "local"); err != nil {
		t.Fatalf("253-char Match pattern should succeed: %v", err)
	}
	_, err := parseSSHConfig(strings.NewReader("Match host "+strings.Repeat("a", 254)+"\n  ProxyJump b\nHost ok\n"), "local")
	assertLimitError(t, err, "254-char Match pattern")

	// Single Match line pattern count: 128 allowed, 129 rejected.
	makePatterns := func(n int) string {
		parts := make([]string, n)
		for i := 0; i < n; i++ {
			parts[i] = fmt.Sprintf("h%d", i)
		}
		return strings.Join(parts, ",")
	}
	if _, err := parseSSHConfig(strings.NewReader("Match host "+makePatterns(128)+"\n  ProxyJump b\nHost ok\n"), "local"); err != nil {
		t.Fatalf("128 Match patterns in one line should succeed: %v", err)
	}
	_, err = parseSSHConfig(strings.NewReader("Match host "+makePatterns(129)+"\n  ProxyJump b\nHost ok\n"), "local")
	assertLimitError(t, err, "129 Match patterns in one line")

	// Skipped Match block count: 256 allowed, 257 rejected.
	var blocks256 strings.Builder
	for i := 0; i < 256; i++ {
		fmt.Fprintf(&blocks256, "Match host b%d\n  ProxyJump jump\n", i)
	}
	blocks256.WriteString("Host ok\n")
	if _, err := parseSSHConfig(strings.NewReader(blocks256.String()), "local"); err != nil {
		t.Fatalf("256 skipped Match blocks should succeed: %v", err)
	}
	_, err = parseSSHConfig(strings.NewReader(blocks256.String()+"Match host extra\n  ProxyJump jump\n"), "local")
	assertLimitError(t, err, "257 skipped Match blocks")

	// Total skipped Match patterns across blocks: 2048 (16*128) allowed, 2049 rejected.
	var total2048 strings.Builder
	pat128 := makePatterns(128)
	for i := 0; i < 16; i++ {
		total2048.WriteString("Match host " + pat128 + "\n  ProxyJump jump\n")
	}
	total2048.WriteString("Host ok\n")
	if _, err := parseSSHConfig(strings.NewReader(total2048.String()), "local"); err != nil {
		t.Fatalf("2048 total skipped Match patterns should succeed: %v", err)
	}
	_, err = parseSSHConfig(strings.NewReader(total2048.String()+"Match host overflow\n  ProxyJump jump\n"), "local")
	assertLimitError(t, err, "2049 total skipped Match patterns")
}

func TestSSHConfigMatchFinalAndMarkedTransition(t *testing.T) {
	// Match final / Match canonical final run on the final pass even without
	// CanonicalizeHostname, so non-harmless directives (e.g. ProxyJump, Include)
	// must skip all hosts without leaking paths, while harmless directives keep them.
	for _, tc := range []struct {
		name      string
		matchLine string
		body      string
		wantSkip  bool
	}{
		{"final ProxyJump", "Match final", "  ProxyJump bastion\n", true},
		{"canonical final ProxyJump", "Match canonical final", "  ProxyJump bastion\n", true},
		{"final Include", "Match final", "  Include ~/.ssh/SECRET_FINAL.conf\n", true},
		{"canonical final Include", "Match canonical final", "  Include ~/.ssh/SECRET_FINAL.conf\n", true},
		{"final harmless", "Match final", "  ServerAliveInterval 60\n  IdentitiesOnly yes\n", false},
		{"canonical final harmless", "Match canonical final", "  ServerAliveInterval 60\n  ProxyJump none\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := "Host a\n  HostName a.example.com\nHost b\n  HostName b.example.com\n" + tc.matchLine + "\n" + tc.body
			p, err := parseSSHConfig(strings.NewReader(cfg), "local")
			if err != nil {
				t.Fatalf("parseSSHConfig failed: %v", err)
			}
			if tc.wantSkip {
				if len(p.Hosts) != 0 || len(p.Skipped) != 2 {
					t.Fatalf("expected all hosts skipped, got hosts=%+v skipped=%+v", p.Hosts, p.Skipped)
				}
			} else {
				if len(p.Hosts) != 2 || len(p.Skipped) != 0 {
					t.Fatalf("expected all hosts imported, got hosts=%+v skipped=%+v", p.Hosts, p.Skipped)
				}
			}
			if encoded, _ := json.Marshal(p); strings.Contains(string(encoded), "SECRET_FINAL") {
				t.Fatalf("leaked included path: %s", encoded)
			}
		})
	}

	// Match final host <x> skips only the matching host.
	p, err := parseSSHConfig(strings.NewReader(`Host prod
  HostName prod.example.com
Host safe
  HostName safe.example.com
Match final host prod.example.com
  ProxyJump bastion
`), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "prod" {
		t.Fatalf("Match final host = %+v, %v", p, err)
	}

	// Harmless directives followed by a non-harmless directive in the same static
	// Match block must transition matchMarked from false to true and skip matching hosts.
	p, err = parseSSHConfig(strings.NewReader(`Host prod
  HostName prod.example.com
Host safe
  HostName safe.example.com
Match host prod.example.com
  ServerAliveInterval 60
  ProxyJump none
  ProxyJump bastion
`), "local")
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "safe" || len(p.Skipped) != 1 || p.Skipped[0].Name != "prod" {
		t.Fatalf("Match harmless then non-harmless = %+v, %v", p, err)
	}
}
