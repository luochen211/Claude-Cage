"""Restore portable login data in the account's own unlocked session."""
import base64
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit


def store_secrets(items):
    if not items:
        return
    from gi.repository import Gio, GLib
    connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    destination = 'org.freedesktop.secrets'
    interface = 'org.freedesktop.Secret'
    def call(path, interface, method, value):
        return connection.call_sync(destination, path, interface, method, value, None,
                                    Gio.DBusCallFlags.NONE, 10000, None).unpack()
    _, session = call('/org/freedesktop/secrets', interface + '.Service', 'OpenSession',
                      GLib.Variant('(sv)', ('plain', GLib.Variant('s', ''))))
    try:
        for item in items:
            secret = base64.b64decode(item['secretBase64'], validate=True)
            properties = {
                interface + '.Item.Label': GLib.Variant('s', item['label']),
                interface + '.Item.Attributes': GLib.Variant('a{ss}', item['attributes']),
            }
            _, prompt = call('/org/freedesktop/secrets/aliases/default', interface + '.Collection',
                             'CreateItem', GLib.Variant('(a{sv}(oayays)b)',
                             (properties, (session, b'', secret, item['contentType']), True)))
            if prompt != '/':
                raise RuntimeError('The account keyring requires confirmation')
    finally:
        call(session, interface + '.Session', 'Close', None)


class Pipe:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.sequence = 0
        self.buffer = b''

    def call(self, method, params=None, session=None, timeout=15):
        self.sequence += 1
        identifier = self.sequence
        message = {'id': identifier, 'method': method, 'params': params or {}}
        if session:
            message['sessionId'] = session
        data = json.dumps(message).encode() + b'\0'
        while data:
            sent = os.write(self.writer, data)
            data = data[sent:]
        until = time.monotonic() + timeout
        while True:
            while b'\0' in self.buffer:
                line, self.buffer = self.buffer.split(b'\0', 1)
                response = json.loads(line)
                if response.get('id') == identifier:
                    if 'error' in response:
                        raise RuntimeError('The application did not accept the login data')
                    return response.get('result', {})
            remaining = until - time.monotonic()
            if remaining <= 0 or not select.select([self.reader], [], [], remaining)[0]:
                raise TimeoutError('Application login import timed out')
            block = os.read(self.reader, 65536)
            if not block:
                raise EOFError('Application closed the import connection')
            self.buffer += block


def store_cookies(command, cookies):
    # Chromium's local debugging pipe avoids opening a TCP listener. The
    # application encrypts and persists its own cookies on a normal close.
    incoming, writer = os.pipe()
    reader, outgoing = os.pipe()
    def child_files():
        if incoming != 3:
            os.dup2(incoming, 3, inheritable=True)
        os.set_inheritable(3, True)
        if outgoing != 4:
            os.dup2(outgoing, 4, inheritable=True)
        os.set_inheritable(4, True)
        os.closerange(5, 65536)
    process = None
    try:
        # Cookie import never needs Desktop identity-observation debug logging.
        env = {key: value for key, value in os.environ.items()
               if key.upper() not in ('DESKTOP_LOG_LEVEL', 'CLAUDE_ENABLE_LOGGING', 'DEBUG')}
        process = subprocess.Popen([*command, '--remote-debugging-pipe'], env=env, close_fds=False,
                                   preexec_fn=child_files)
        os.close(incoming)
        incoming = None
        os.close(outgoing)
        outgoing = None
        protocol = Pipe(reader, writer)
        until = time.monotonic() + 25
        while True:
            targets = protocol.call('Target.getTargets').get('targetInfos', [])
            target = next((item for item in targets if item['type'] == 'page'), None)
            if target:
                break
            if time.monotonic() >= until or process.poll() is not None:
                raise TimeoutError('Application login session did not open')
            time.sleep(.1)
        session = protocol.call('Target.attachToTarget', {'targetId': target['targetId'], 'flatten': True})['sessionId']
        protocol.call('Network.setCookies', {'cookies': cookies}, session)
        urls = list({cookie.get('url') or 'https://' + cookie['domain'].lstrip('.') + cookie.get('path', '/') for cookie in cookies})
        actual = protocol.call('Network.getCookies', {'urls': urls}, session).get('cookies', [])
        wanted = {((c.get('domain') or urlsplit(c['url']).hostname).lstrip('.'), c.get('path', '/'), c['name'], c['value']) for c in cookies}
        observed = {(c['domain'].lstrip('.'), c.get('path', '/'), c['name'], c['value']) for c in actual}
        if not wanted.issubset(observed):
            raise RuntimeError('Application login cookies were not confirmed')
        try:
            protocol.call('Browser.close', timeout=5)
        except EOFError:
            pass
        if process.wait(timeout=8) != 0:
            raise RuntimeError('Application did not finish saving login data')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for fd in (incoming, writer, reader, outgoing):
            if fd is not None:
                os.close(fd)


def restore(base, command):
    pending = base / 'authorization.json'
    if not pending.exists():
        return
    if pending.is_symlink():
        raise ValueError('Unexpected authorization file')
    payload = json.loads(pending.read_bytes())
    receipt = base / '.authorization-imported.json'
    if receipt.exists() and json.loads(receipt.read_bytes()).get('digest') == payload['digest']:
        pending.unlink()
        return
    store_secrets(payload.get('secrets', []))
    if payload.get('cookies'):
        store_cookies(command, payload['cookies'])
    staged = base / '.authorization-imported.tmp'
    with staged.open('w') as file:
        json.dump({'digest': payload['digest'], 'cookies': len(payload.get('cookies', [])),
                   'secrets': len(payload.get('secrets', []))}, file)
        file.flush()
        os.fsync(file.fileno())
    staged.replace(receipt)
    pending.unlink()
    (base / '.authorization-import-failed').unlink(missing_ok=True)


def restore_browser(base):
    """Import before either browser or Desktop opens its encrypted storage."""
    pending = base / 'browser-authorization.json'
    if not pending.exists():
        return
    if pending.is_symlink():
        raise ValueError('Unexpected browser authorization file')
    payload = json.loads(pending.read_bytes())
    store_secrets(payload['secrets'])
    pending.unlink()


def main():
    os.umask(0o077)
    base = Path(sys.argv[1])
    command = sys.argv[2:]
    if command == ['--browser']:
        restore_browser(base)
        return
    if not base.is_absolute() or not command:
        raise ValueError('Application and account directory are required')
    def stop(number, _):
        raise SystemExit(128 + number)
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, stop)
    try:
        restore(base, command)
    except Exception:
        (base / '.authorization-import-failed').write_text('Desktop authorization was not restored. The import data is preserved.\n')
        raise SystemExit('Desktop authorization restore failed; the import data is preserved.')
    os.execvp(command[0], command)


if __name__ == '__main__':
    main()
