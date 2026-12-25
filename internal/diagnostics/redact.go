// Package diagnostics owns Cage's local, bounded diagnostic record. Never pass
// terminal traffic, user files, request bodies or credential objects to it.
package diagnostics

import (
	"regexp"
	"strings"
)

const ipv4Address = `(?:[0-9]{1,3}\.){3}[0-9]{1,3}`

// Require either eight groups, an embedded IPv4 tail, or "::". Matching any
// colon-separated hex would also erase timestamps and their diagnostic value.
const ipv6Address = `(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){6}` + ipv4Address + `|(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{0,4}::[0-9a-f:.]*)`

type redactionPattern struct {
	re          *regexp.Regexp
	replacement string
}

const pathRoot = `(?:[a-z]:[\\/]|\\{1,2}Users[\\/]|/(?:Users|home|Volumes|mnt|media|private|tmp|var|opt|Applications|usr|etc|run)/)`

var prePathPatterns = []redactionPattern{
	{regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`), ""},
	{regexp.MustCompile(`(?im)^(\s*(?:cookie|set-cookie|authorization|proxy-authorization)\s*[:=]).*$`), "${1} [redacted]"},
	{regexp.MustCompile(`(?i)(host key mismatch, server send:)\s*[^\r\n"]+`), "${1} [redacted key]"},
	{regexp.MustCompile(`(?is)-----BEGIN [^-]*(?:PRIVATE KEY|CERTIFICATE)-----.*?(?:-----END [^-]+-----|$)`), "[redacted key]"},
	{regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s<>"'` + "`" + `]+`), "[url]"},
	{regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+[a-z0-9._~+/=-]+`), "[redacted authorization]"},
	{regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|secret|client[_-]?secret|authorization|proxy-authorization|cookie|set-cookie|auth|credential|subscription[_-]?url)["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)`), "${1}[redacted]"},
	{regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b`), "[redacted token]"},
	// Imported proxy names are replaced with 24-character node IDs at runtime.
	{regexp.MustCompile(`\b(?:[a-fA-F0-9]{24,}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})\b`), "[redacted id]"},
	// Quoted paths are masked whole before unquoted rules so spaces and
	// embedded apostrophes inside quotes never leak past the closing quote.
	// Lima formats socket paths with Go's %#q, usually as backtick strings.
	{regexp.MustCompile("(?i)`(?:[a-z]:[\\\\/]|/|\\\\\\\\)[^`\\r\\n]+`"), "`[home path]`"},
	{regexp.MustCompile(`(?i)"` + pathRoot + `[^"\r\n]+"`), `"[home path]"`},
	{regexp.MustCompile("(?i)'" + pathRoot + "[^'\\r\\n]+(?:'+[^\\s\"'<>:;,.`)\\]}][^'\\r\\n]*)*'"), "'[home path]'"},
}

// Unquoted paths fail closed (masking spaces in directory and file names) and
// stop early only at an explicit diagnostic boundary matched by pathBoundary.
var unquotedPathPatterns = []*regexp.Regexp{
	// Consecutive drive paths can share one unquoted command line. Consume
	// the next drive separator too, but retain a trailing ": error". Older
	// records may have lost the drive letter just after a masked path.
	regexp.MustCompile("(?i)(?:(?:[a-z]|\\[home path\\]):[\\\\/]|\\\\{1,2}Users[\\\\/])(?:[^\\r\\n\"'<>:`]|:[\\\\/])+"),
	regexp.MustCompile("(?i)/(?:Users|home|Volumes|mnt|media|private|tmp|var|opt|Applications)/[^\\r\\n\"'<>:`]+"),
	// An apostrophe inside a name can leave a suffix after the mask, even
	// in an old log. Keep closing quotes followed by a space, bracket or error.
	regexp.MustCompile("\\[home path\\](?:'+[^\\s\"'<>:;,.`)\\]}\\[][^\\r\\n\"'<>:`]*)+"),
}

const (
	// Strict boundary after a diagnostic keyword: avoids matching inside
	// filenames or paths such as "what failed.txt", "my error.log", or "error/".
	boundaryEnd = `(?:$|[\s:,;)\]}]|[.!?](?:\s|$))`

	// Repository source path without leading slash (e.g. internal/diagnostics/safety.go).
	repoSourcePath = repoSourceLead + sourceFile + boundaryEnd

	// Start of another rooted path, already-masked placeholder, or repo source path.
	pathTarget = `(?:/(?:Users|home|Volumes|mnt|media|private|tmp|var|opt|Applications|usr|etc|run)/|[A-Za-z]:[\\/]|\\{1,2}Users[\\/]|["'` + "`" + `]?\[home path\]|` + repoSourcePath + `)`
)

// Clear boundaries where an unquoted path ends and trailing diagnostic text
// begins. Keywords stay lowercase and specific so spaced personal folders
// (e.g. "My Very Secret Folder", "Meeting with Bob", "error logs", "Dr. Smith",
// "Project Alpha; Beta", "My. The Secret", "my read/write folder") stay masked.
var pathBoundary = regexp.MustCompile(
	`\. (?:(?:It|This) (?:is|was|has|may|must|cannot|could|will|should)|The [a-z]+ (?:is|was|has|failed|could|cannot|will|must|should|does|did)|(?:Please|Try|Check|See|Use|Run) [a-z]+|Cannot|Could not|Unable to|Failed to|No such)\b` +
		`|; (?:cause=|err(?:or)?[=:\s]|status[=:\s]|code[=:\s]|reason=|(?:exit|failed|timed out)\b|` + pathTarget + `)` +
		`| (?:to|from|into|onto|-[A-Za-z]) ` + pathTarget +
		`| (?:` +
		`failed(?:$|[,;)\]]|[.!?](?:\s|$)|\s*\(| (?:with|to|for|in|on|at|while|when|because|due|during|after|before|reading|writing|opening|starting|stopping|connecting|resolving|binding)\b)|` +
		`error(?:$|[,;)\]]|[.!?](?:\s|$)|\s*\(| (?:code|status|while|when|reading|writing|opening|starting|stopping|connecting|resolving|binding|occurred)\b)|` +
		`(?:exited|returned|terminated|aborted|refused|denied|rejected|closed|unreadable|missing)(?:$|[,;)\]]|[.!?](?:\s|$)|\s*\(| (?:with|by|from|to|in|on|at|for|while|when|because|due|during|after|before|code|status|-?[0-9]+)\b)|` +
		`read/write(?:$|[,;)\]]|[.!?](?:\s|$)| (?:error|failed|timeout|timed out|denied|refused|closed|broken|permission|i/o)\b)|` +
		`(?:timed out|not found|does not exist|no such|is not|is also|is too|is held|was not|could not|cannot|can't|unable to|would need|must be|should be|test is|i/o|(?:while|when) (?:[a-z]+ing|the|a|an|it|not|no)|via (?:https?/[0-9.]+|tls(?:/[0-9.]+)?|ssl(?:/[0-9.]+)?|ssh|tcp(?:/ip)?|udp|socks[45]?|proxy|socket|unix|stdio)|with (?:n/a|timeout|error|exit|status|code|i/o))` + boundaryEnd +
		`)`,
)

var (
	// Start of another rooted, masked, or repo source path inside an unquoted match.
	rootedPathStart = regexp.MustCompile(`(?i)(?:^|\s)` + pathTarget)
	// Known diagnostic tokens containing '/' that are not personal path fragments.
	safeSlashToken = regexp.MustCompile(
		`(?i)\b(?:i/o|n/a|read/write|(?:https?|tls|ssl|tcp|udp)/[0-9a-z.]+|` + repoSourceLead + sourceFile + `(?::[0-9]+)?)\b`,
	)
	// Narrow exemption for lowercase non-path error identifiers such as "failed with foo\bar".
	safeErrorBackslash = regexp.MustCompile(`^ failed with [a-z0-9_-]+\\[a-z0-9_-]+(?:$|\s)`)
	// Trailing filename pattern including Unicode stems, parenthesized/bracketed
	// suffixes, single-letter, digit-leading, and longer extensions
	// (e.g. "report.txt", "机密.pdf", "secret.7z", "secret.sqlite3", "(copy).c").
	// Requires at least one letter in the extension so numeric versions like 1.5
	// in diagnostic prose are not mistaken for filenames.
	trailingFilename = regexp.MustCompile(`(?i)(?:(?:^|[\s/\\])[^\s/\\."':<>` + "`" + `]+|[)\]])(?:\.tar)?\.(?:[a-z][a-z0-9]{0,7}|[0-9]+[a-z][a-z0-9]{0,6})$`)
)

var postPathPatterns = []redactionPattern{
	// Standard read-only/system Unix roots end at whitespace so unquoted paths
	// such as /usr/bin/ssh do not swallow arbitrary trailing text on the line.
	{regexp.MustCompile("(?i)/(?:usr|etc|run)/[^\\s\"'<>:`]+"), "[home path]"},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), "[email]"},
	// IPv6 must precede IPv4 so mapped addresses are removed as a whole. These
	// expressions also run in GuestRunner's Python re engine.
	{regexp.MustCompile(`(?i)(^|[^a-z0-9_])(?:\[` + ipv6Address + `(?:%[a-z0-9_.-]+)?\](?::[0-9]+)?|` + ipv6Address + `(?:%[a-z0-9_.-]+)?)`), "${1}[ip]"},
	{regexp.MustCompile(`\b` + ipv4Address + `\b(?::[0-9]+)?`), "[ip]"},
	// Older logs already contain masked IPs with their original ports attached.
	{regexp.MustCompile(`\[ip\]:[0-9]+`), "[ip]"},
}

// Core errors contain bare endpoints as well as URLs. Match the whole endpoint,
// including its port, before considering a dotted word in a diagnostic message.
const bareHost = `(?i:(?:[a-z0-9_][a-z0-9_-]*\.)+(?:xn--[a-z0-9-]+|[a-z]{2,}(?:-[a-z0-9-]+)?)\b\.?(?::[0-9]+)?)`
const operationLead = `(?:call |then |recovery=)`
const localeLead = `(?:Locale=|LANG=|LC_ALL=|locale \()`
const sourceFile = `[a-z0-9][a-z0-9_-]*(?:\.go|(?:\.test)?\.mjs)`
const cageFile = `(?:lima\.yaml|setup\.sh|` + sourceFile + `)`
const fileLead = `(?:writing|reading|opening) (?:` + cageFile + ` and )*`
const sourceLead = `panic at `
const repoSourceLead = `(?:cmd|internal|ui)/(?:[a-z0-9_-]+/)*`

// usererror.Coded closes a message with （代码 <code>）. Internal diagnostic
// codes are dotted, so bareHost would mask them. The marker does not start on a
// word boundary, unlike the leads above, so it has to be its own alternative.
// The same dotted words without the marker are still hosts.
const diagnosticLead = `（代码 `

// Known usererror.Coded diagnostic codes across Cage (network dial failures in
// docs/guide/network.md and package/share/environment/browser/app errors).
// Any other reason, an extra label, or a port remains a host.
const diagnosticCode = `(?:package\.(?:source\.blocked|lock\.busy)|` +
	`environment\.control\.attach|` +
	`share\.unmounted|` +
	`browser\.(?:` +
	`control\.(?:starting|busy|timeout|unavailable|gateway_timeout|tab_open)|` +
	`ssh\.(?:forward|host_key|config|auth|refused|timeout|unreachable|handshake|interrupted|failed))|` +
	`app\.(?:` +
	`version\.(?:certificate|forbidden|timeout|interrupted|invalid|failed)|` +
	`download\.forbidden)|` +
	`node\.(?:` +
	`bind\.(?:interface-missing|address-unavailable|refused)|` +
	`resolve\.(?:not-found|unavailable)|` +
	`connect\.(?:refused|timeout|unreachable|reset)|` +
	`handshake\.(?:reality|ech|host-key|http-302|session-closed|certificate|not-tls|rejected|timeout|closed|tls)|` +
	`forward\.closed))`

var hostInMessage = regexp.MustCompile(
	diagnosticLead + diagnosticCode + `(?:）|(?m:$))|` +
		`(\b(?:` + operationLead + `|` + localeLead + `|` + fileLead + `|` + sourceLead + `|` + repoSourceLead + `)|` + diagnosticLead + `|\b)(` + bareHost + `)`,
)

// A filename such as setup.sh can also be an endpoint. Preserve only complete,
// known diagnostic forms and source files in explicit diagnostic or repository
// path contexts. A port or a further domain label still masks the host.
var publicDiagnostic = regexp.MustCompile(`^(?:` +
	operationLead + `(?:network\.check|settings\.probe|proxy\.(?:route|select))|` +
	localeLead + `(?:C|[a-zA-Z]{2,3}_[a-zA-Z]{2,3})\.UTF-8|` +
	fileLead + cageFile + `\.?|` +
	sourceLead + sourceFile + `:[0-9]+|` +
	repoSourceLead + sourceFile + `(?::[0-9]+|\.)?|` +
	diagnosticLead + diagnosticCode + `）?)$`)

func findPathBoundary(chunk string, next string) int {
	probe := chunk
	if strings.HasPrefix(next, "'[home path]'") ||
		strings.HasPrefix(next, `"[home path]"`) ||
		strings.HasPrefix(next, "`[home path]`") {
		probe = chunk + "[home path]"
	}
	for offset := 1; offset < len(chunk); {
		loc := pathBoundary.FindStringIndex(probe[offset:])
		if loc == nil {
			return -1
		}
		cut := offset + loc[0]
		if cut >= len(chunk) {
			return -1
		}
		tail := probe[cut:]
		segment := tail
		if nextPath := rootedPathStart.FindStringIndex(tail); nextPath != nil {
			segment = tail[:nextPath[0]]
		}
		cleaned := safeSlashToken.ReplaceAllString(segment, " ")
		slashOK := !strings.Contains(cleaned, "/")
		backslashOK := !strings.Contains(cleaned, `\`) ||
			(strings.Count(cleaned, `\`) == 1 && safeErrorBackslash.MatchString(cleaned))
		if slashOK && backslashOK && !trailingFilename.MatchString(cleaned) {
			return cut
		}
		offset = cut + 1
	}
	return -1
}

func redactUnquotedPaths(s string, re *regexp.Regexp) string {
	var out strings.Builder
	pos := 0
	for pos < len(s) {
		loc := re.FindStringIndex(s[pos:])
		if loc == nil {
			out.WriteString(s[pos:])
			break
		}
		start, end := pos+loc[0], pos+loc[1]
		out.WriteString(s[pos:start])
		if cut := findPathBoundary(s[start:end], s[end:]); cut > 0 {
			out.WriteString("[home path]")
			pos = start + cut
			continue
		}
		out.WriteString("[home path]")
		pos = end
	}
	return out.String()
}

func Redact(s string) string {
	return RedactWithPublicNames(s, nil)
}

// RedactWithPublicNames keeps exact public protocol names in Agent feedback.
// A URL, a host with a port or an additional domain label is still private.
func RedactWithPublicNames(s string, names map[string]bool) string {
	for _, p := range prePathPatterns {
		s = p.re.ReplaceAllString(s, p.replacement)
	}
	for _, re := range unquotedPathPatterns {
		s = redactUnquotedPaths(s, re)
	}
	for _, p := range postPathPatterns {
		s = p.re.ReplaceAllString(s, p.replacement)
	}
	s = hostInMessage.ReplaceAllStringFunc(s, func(match string) string {
		if publicDiagnostic.MatchString(match) {
			return match
		}
		parts := hostInMessage.FindStringSubmatch(match)
		if names[strings.TrimSuffix(parts[2], ".")] {
			return match
		}
		return parts[1] + "[host]"
	})
	return strings.ToValidUTF8(s, "�")
}
