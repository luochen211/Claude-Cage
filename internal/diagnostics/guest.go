package diagnostics

import (
	"encoding/json"
	"strings"
)

// GuestRunner uses the same redaction expressions as the host, before journald
// receives service output. stdin and systemd notify sockets remain inherited.
func GuestRunner() string {
	encodeRules := func(items []redactionPattern) []byte {
		rules := make([][2]string, 0, len(items))
		for _, p := range items {
			rules = append(rules, [2]string{p.re.String(), strings.ReplaceAll(p.replacement, "${1}", `\g<1>`)})
		}
		b, _ := json.Marshal(rules)
		return b
	}
	unquoted := make([]string, 0, len(unquotedPathPatterns))
	for _, re := range unquotedPathPatterns {
		unquoted = append(unquoted, re.String())
	}
	unquotedJSON, _ := json.Marshal(unquoted)
	return "#!/usr/bin/python3\n" + `import json, os, re, select, signal, subprocess, sys
pre_rules = [(re.compile(pattern, re.ASCII), replacement) for pattern, replacement in json.loads(` + string(mustJSON(string(encodeRules(prePathPatterns)))) + `)]
unquoted_path_rules = [re.compile(pattern, re.ASCII) for pattern in json.loads(` + string(mustJSON(string(unquotedJSON))) + `)]
path_boundary = re.compile(` + string(mustJSON(pathBoundary.String())) + `, re.ASCII)
rooted_path_start = re.compile(` + string(mustJSON(rootedPathStart.String())) + `, re.ASCII)
safe_slash_token = re.compile(` + string(mustJSON(safeSlashToken.String())) + `, re.ASCII)
safe_error_backslash = re.compile(` + string(mustJSON(safeErrorBackslash.String())) + `, re.ASCII)
trailing_filename = re.compile(` + string(mustJSON(trailingFilename.String())) + `, re.ASCII)
post_rules = [(re.compile(pattern, re.ASCII), replacement) for pattern, replacement in json.loads(` + string(mustJSON(string(encodeRules(postPathPatterns)))) + `)]
host_in_message = re.compile(` + string(mustJSON(hostInMessage.String())) + `, re.ASCII)
public_diagnostic = re.compile(` + string(mustJSON(publicDiagnostic.String())) + `, re.ASCII)
private_block_begin = re.compile(` + string(mustJSON(privateBlockBegin.String())) + `, re.ASCII)
def find_path_boundary(chunk, nxt):
    probe = chunk
    if nxt.startswith("'[home path]'") or nxt.startswith('"[home path]"') or nxt.startswith('\x60[home path]\x60'):
        probe = chunk + '[home path]'
    offset = 1
    while offset < len(chunk):
        loc = path_boundary.search(probe, offset)
        if not loc:
            return -1
        cut = loc.start()
        if cut >= len(chunk):
            return -1
        tail = probe[cut:]
        next_path = rooted_path_start.search(tail)
        segment = tail[:next_path.start()] if next_path else tail
        cleaned = safe_slash_token.sub(' ', segment)
        slash_ok = '/' not in cleaned
        backslash_ok = '\\' not in cleaned or (cleaned.count('\\') == 1 and bool(safe_error_backslash.search(cleaned)))
        if slash_ok and backslash_ok and not trailing_filename.search(cleaned):
            return cut
        offset = cut + 1
    return -1
def redact_unquoted_paths(text, pattern):
    out = []
    pos = 0
    while pos < len(text):
        match = pattern.search(text, pos)
        if not match:
            out.append(text[pos:])
            break
        start, end = match.span()
        out.append(text[pos:start])
        cut = find_path_boundary(text[start:end], text[end:])
        if cut > 0:
            out.append('[home path]')
            pos = start + cut
            continue
        out.append('[home path]')
        pos = end
    return ''.join(out)
def redact_host(match):
    return match[0] if public_diagnostic.fullmatch(match[0]) else match[1] + '[host]'
# Handle stop signals before the child exists, so a stop that arrives while
# it is starting is still forwarded and reported as requested. Use a wakeup
# pipe with select() so a signal delivered right before entering read() cannot
# sit pending behind a blocking pipe read until the child exits.
child = None
stopped_signal = 0
def forward(sig):
    try:
        child.send_signal(sig)
    except ProcessLookupError:
        pass
def stop(sig, _frame):
    global stopped_signal
    stopped_signal = sig
    if child is not None:
        forward(sig)
wake_r, wake_w = os.pipe()
os.set_blocking(wake_r, False)
os.set_blocking(wake_w, False)
signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
    signal.signal(sig, stop)
child = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
if stopped_signal:
    forward(stopped_signal)
fd = child.stdout.fileno()
os.set_blocking(fd, False)
# A disconnected journal must not kill the service or turn its exit code
# into Python's 120 on the final stdout flush. Keep draining the child.
log_open = True
def write_log(line):
    global log_open
    if not log_open:
        return
    try:
        print(line, flush=True)
    except (BrokenPipeError, ConnectionResetError):
        log_open = False
        with open(os.devnull, 'wb') as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
private_key = False
def emit(data):
    global private_key
    line = data.decode('utf-8', 'replace')
    if private_block_begin.search(line):
        private_key = True
    if private_key:
        if '-----END ' in line:
            private_key = False
        return
    for pattern, replacement in pre_rules:
        line = pattern.sub(lambda match: match.expand(replacement), line)
    for pattern in unquoted_path_rules:
        line = redact_unquoted_paths(line, pattern)
    for pattern, replacement in post_rules:
        line = pattern.sub(lambda match: match.expand(replacement), line)
    write_log(host_in_message.sub(redact_host, line).rstrip())
buf = bytearray()
discarding = False
while True:
    ready, _, _ = select.select([fd, wake_r], [], [])
    if wake_r in ready:
        try:
            while os.read(wake_r, 4096):
                pass
        except BlockingIOError:
            pass
    if fd not in ready:
        continue
    try:
        chunk = os.read(fd, 8192)
    except BlockingIOError:
        continue
    if not chunk:
        if discarding:
            write_log('[oversized output line omitted]')
        elif buf:
            emit(bytes(buf))
        break
    pos = 0
    while log_open and pos < len(chunk):
        nl = chunk.find(b'\n', pos)
        if discarding:
            if nl == -1:
                break
            write_log('[oversized output line omitted]')
            discarding = False
            pos = nl + 1
            continue
        if nl != -1:
            part = chunk[pos:nl + 1]
            if len(buf) + len(part) > 24576:
                buf.clear()
                write_log('[oversized output line omitted]')
            else:
                buf.extend(part)
                emit(bytes(buf))
                buf.clear()
            pos = nl + 1
        else:
            part = chunk[pos:]
            if len(buf) + len(part) > 24576:
                buf.clear()
                discarding = True
            else:
                buf.extend(part)
            break
child.stdout.close()
signal.set_wakeup_fd(-1)
os.close(wake_r)
os.close(wake_w)
code = child.wait()
if stopped_signal and code in (-stopped_signal, 128 + stopped_signal):
    code = 0
sys.exit(code if code >= 0 else 128-code)
`
}
func mustJSON(v string) []byte { b, _ := json.Marshal(v); return b }
