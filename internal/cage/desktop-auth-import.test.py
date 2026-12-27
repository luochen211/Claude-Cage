"""Portable browser login keys are restored before the application starts."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest
import os
import shutil
import subprocess
import sys
from unittest.mock import patch

api = runpy.run_path(str(Path(__file__).with_name('desktop-auth-import.py')))
browser = runpy.run_path(str(Path(__file__).with_name('desktop-auth-browser.py')))


class BrowserAuthorization(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('dbus-run-session') and shutil.which('gnome-keyring-daemon'),
                         'Requires Linux Secret Service in an isolated D-Bus session')
    def test_application_secret_is_readable_from_a_fresh_real_keyring(self):
        probe = subprocess.run([sys.executable, '-I', '-c', 'from gi.repository import Gio, GLib'], capture_output=True)
        if probe.returncode:
            self.skipTest('Python GObject bindings are unavailable')
        worker = '''import base64,runpy,subprocess,sys
from gi.repository import Gio, GLib
subprocess.run(['gnome-keyring-daemon','--unlock','--components=secrets'],input=b'test-only-password',check=True,capture_output=True)
api=runpy.run_path(sys.argv[1])
item={'label':'Claude login test','attributes':{'application':'Claude','service':'migration-test'},'secretBase64':base64.b64encode(b'test-grant').decode(),'contentType':'text/plain'}
api['store_secrets']([item])
bus=Gio.bus_get_sync(Gio.BusType.SESSION,None)
def call(path,interface,method,params):
    return bus.call_sync('org.freedesktop.secrets',path,interface,method,params,None,Gio.DBusCallFlags.NONE,10000,None).unpack()
items,locked=call('/org/freedesktop/secrets','org.freedesktop.Secret.Service','SearchItems',GLib.Variant('(a{ss})',({'service':'migration-test'},)))
assert len(items)==1 and not locked
_,session=call('/org/freedesktop/secrets','org.freedesktop.Secret.Service','OpenSession',GLib.Variant('(sv)',('plain',GLib.Variant('s',''))))
try:
    secret,=call(items[0],'org.freedesktop.Secret.Item','GetSecret',GLib.Variant('(o)',(session,)))
    assert bytes(secret[2])==b'test-grant'
finally:
    call(session,'org.freedesktop.Secret.Session','Close',None)
'''
        with tempfile.TemporaryDirectory(prefix='login-', dir='/tmp') as folder:
            home, runtime = Path(folder) / 'h', Path(folder) / 'r'
            home.mkdir(mode=0o700)
            runtime.mkdir(mode=0o700)
            result = subprocess.run(['dbus-run-session', '--', sys.executable, '-I', '-c', worker,
                                     str(Path(__file__).with_name('desktop-auth-import.py').resolve())],
                                    env=dict(os.environ, HOME=str(home), XDG_RUNTIME_DIR=str(runtime)),
                                    capture_output=True, timeout=35)
            self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_keyring_failure_preserves_retry_data_and_success_does_not_replay_it(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            pending = base / 'browser-authorization.json'
            items = [{'label': 'Chrome Safe Storage', 'secretBase64': 'dGVzdA=='}]
            pending.write_text(json.dumps({'secrets': items}))
            function = api['restore_browser']
            with patch.dict(function.__globals__, store_secrets=lambda _: (_ for _ in ()).throw(RuntimeError('locked'))):
                with self.assertRaises(RuntimeError):
                    function(base)
            self.assertTrue(pending.exists())
            calls = []
            with patch.dict(function.__globals__, store_secrets=calls.append):
                function(base)
                function(base)
            self.assertEqual(calls, [items])
            self.assertFalse(pending.exists())

    def test_import_uses_the_browser_that_owns_the_login_files(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / 'browser.json').write_text(json.dumps({'engine': 'firefox', 'home': 'about:newtab'}))
            (base / 'browser-state.json').write_text(json.dumps({'engine': 'chrome'}))
            with patch('os.access', return_value=True):
                options = browser['browser_options'](base / 'home')
            self.assertEqual(options, {'engine': 'chrome', 'home': 'about:newtab'})
            with patch('os.access', return_value=False), self.assertRaisesRegex(RuntimeError, 'Install Chrome'):
                browser['browser_options'](base / 'home')

    @unittest.skipIf(os.name == 'nt', 'Chromium remote-debugging-pipe uses POSIX descriptors 3 and 4')
    def test_store_cookies_strips_desktop_debug_environment(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            capture = base / 'child-env.json'
            peer = base / 'peer.py'
            peer.write_text(
                'import json, os, sys\n'
                'from pathlib import Path\n'
                'assert "--remote-debugging-pipe" in sys.argv\n'
                'Path(sys.argv[1]).write_text(json.dumps(dict(os.environ)))\n'
                'buf = b""\n'
                'stored = []\n'
                'def send(obj):\n'
                '    data = json.dumps(obj).encode() + b"\\0"\n'
                '    while data:\n'
                '        n = os.write(4, data)\n'
                '        data = data[n:]\n'
                'while True:\n'
                '    chunk = os.read(3, 65536)\n'
                '    if not chunk:\n'
                '        break\n'
                '    buf += chunk\n'
                '    while b"\\0" in buf:\n'
                '        raw, buf = buf.split(b"\\0", 1)\n'
                '        msg = json.loads(raw)\n'
                '        m, mid = msg["method"], msg["id"]\n'
                '        if m == "Target.getTargets":\n'
                '            send({"id": mid, "result": {"targetInfos": [{"type": "page", "targetId": "p1"}]}})\n'
                '        elif m == "Target.attachToTarget":\n'
                '            send({"id": mid, "result": {"sessionId": "s1"}})\n'
                '        elif m == "Network.setCookies":\n'
                '            stored = msg["params"]["cookies"]\n'
                '            send({"id": mid, "result": {}})\n'
                '        elif m == "Network.getCookies":\n'
                '            send({"id": mid, "result": {"cookies": stored}})\n'
                '        elif m == "Browser.close":\n'
                '            send({"id": mid, "result": {}})\n'
                '            sys.exit(0)\n'
            )
            cookies = [{'domain': '.claude.ai', 'path': '/', 'name': 'sessionKey', 'value': 'fixture'}]
            injected = {
                'DESKTOP_LOG_LEVEL': 'debug',
                'CLAUDE_ENABLE_LOGGING': '1',
                'DEBUG': 'current-account',
                'TEST_COOKIE_IMPORT_KEEP': 'yes',
            }
            with patch.dict(os.environ, injected, clear=False):
                api['store_cookies']([sys.executable, '-I', str(peer), str(capture)], cookies)
                # Parent environment stays intact for the subsequent execvp when observation is active.
                self.assertEqual(os.environ.get('DESKTOP_LOG_LEVEL'), 'debug')
                self.assertEqual(os.environ.get('CLAUDE_ENABLE_LOGGING'), '1')
                self.assertEqual(os.environ.get('DEBUG'), 'current-account')
            child_env = json.loads(capture.read_text())
            self.assertEqual(child_env.get('TEST_COOKIE_IMPORT_KEEP'), 'yes')
            for forbidden in ('DESKTOP_LOG_LEVEL', 'CLAUDE_ENABLE_LOGGING', 'DEBUG'):
                self.assertNotIn(forbidden, child_env)


if __name__ == '__main__':
    unittest.main()
