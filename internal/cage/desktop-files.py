#!/usr/bin/python3
"""Private FileChooser portal and host file ingress for one desktop session."""
import ctypes as C
from ctypes.util import find_library
from http.server import BaseHTTPRequestHandler
import json
import math
import os
from pathlib import Path
try:
    import pwd
except ImportError:
    pwd = None
import re
import select
import shutil
import socketserver
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import parse_qs, unquote, urlsplit

LIMIT = 2 * 1024 ** 3
DEFAULT_DESKTOP = Path('/run/desktop-session')
URL_OPENER = '/usr/local/bin/xdg-open'
PORTAL = 'org.freedesktop.portal.FileChooser'
ROOT = '/org/freedesktop/portal/desktop'
SETTINGS_PORTAL = 'org.freedesktop.portal.Settings'
APPEARANCE_NS = 'org.freedesktop.appearance'
COLOR_SCHEMES = {'': 0, 'dark': 1, 'light': 2}


def initial_color_scheme():
    override = os.environ.get('THEME_VARIANT_FILE', '')
    if override:
        candidate = Path(override)
    else:
        base = Path.home()
        if pwd is not None and hasattr(os, 'geteuid'):
            try:
                base = Path(pwd.getpwuid(os.geteuid()).pw_dir)
            except (KeyError, OSError):
                pass
        candidate = base / '.config/workbench/theme-variant'
    try:
        if candidate.is_symlink() or not candidate.is_file():
            return 0
        variant = candidate.read_text(encoding='utf-8').strip()
    except (OSError, UnicodeError):
        return 0
    return COLOR_SCHEMES.get(variant, 0)


def image_context():
    result = subprocess.run(['/usr/local/libexec/native-input', '--request'],
                            input=b'{"mode":"status"}\n', stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=4)
    value = json.loads(result.stdout)
    context = value.get('context', '')
    if value.get('available') is not True or not re.fullmatch('[a-f0-9]{32}', context):
        raise ValueError('图片接收位置尚未聚焦，请点击输入框后重试')
    return context


class Broker:
    def __init__(self, directory, deliver=lambda request, paths: None, downloads=None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.deliver = deliver
        self.downloads = downloads
        self.requests = {}
        self.lock = threading.RLock()

    def start(self, kind='paste', multiple=True, **metadata):
        if kind not in ('paste', 'drop', 'image', 'chooser', 'save', 'open'):
            raise ValueError('文件传递方式无效')
        if kind == 'image':
            metadata['image_context'] = image_context()
            multiple = False
        with self.lock:
            if len(self.requests) >= 32:
                raise ValueError('请先完成已打开的文件窗口')
            key = str(uuid.uuid4())
            self.requests[key] = dict(id=key, kind=kind, multiple=multiple,
                                      files=[], busy=False, created=time.monotonic(), **metadata)
        return {'id': key}

    def snapshot(self):
        with self.lock:
            for key, request in list(self.requests.items()):
                if request['kind'] == 'open' and time.monotonic() - request['created'] > 60:
                    self.complete_open(key, '本机文件操作已超时，请重新打开')
            return {'uploads': [dict(id=r['id'], multiple=r['multiple'],
                                     title=r.get('title', ''), target='desktop',
                                     directory=r.get('directory', False))
                                for r in self.requests.values() if r['kind'] == 'chooser'],
                    'downloads': self.downloads.snapshot() if self.downloads else [],
                    'opens': [{'id': r['id']} for r in self.requests.values()
                              if r['kind'] == 'open' and not r['busy']]}

    def open_path(self, path, action='open', **metadata):
        if action not in ('open', 'reveal') or not isinstance(path, str) or not path or '\x00' in path:
            raise ValueError('文件打开请求无效')
        if path.startswith('file:'):
            uri = urlsplit(path)
            if uri.scheme != 'file' or uri.netloc not in ('', 'localhost') or uri.query or uri.fragment:
                raise ValueError('请选择本机项目中的文件')
            path = unquote(uri.path, errors='strict')
        if not Path(path).is_absolute():
            raise ValueError('文件打开请求需要绝对路径')
        path = str(Path(path).resolve(strict=True))
        return self.start('open', False, path=path, action=action, **metadata)

    def claim_open(self, key):
        with self.lock:
            request = self.requests.get(key)
            if not request or request['kind'] != 'open' or request['busy']:
                return {'handled': True}
            if time.monotonic() - request['created'] > 60:
                self.complete_open(key, '本机文件操作已超时，请重新打开')
                return {'handled': True}
            request['busy'] = True
            path = request['path']
            action = request['action']
        resolved = {'path': path}
        if self.downloads:
            try:
                if hasattr(self.downloads, 'resolve_open'):
                    resolved = self.downloads.resolve_open(path)
                else:
                    resolved = {'path': self.downloads.host_visible_path(path)}
            except ValueError as error:
                return {'error': str(error)}
        reply = {'id': key, 'path': resolved['path'], 'action': action}
        if resolved.get('download_id'):
            reply['download_id'] = resolved['download_id']
        if resolved.get('directory'):
            reply['directory'] = True
        return reply

    def complete_open(self, key, error=''):
        with self.lock:
            request = self.requests.get(key)
            if not request or request['kind'] != 'open':
                return {'ok': True}
            del self.requests[key]
        if request.get('handle'):
            self.deliver(request, None if error else [])
        return {'ok': True}

    def get(self, key):
        if key not in self.requests:
            raise ValueError('上传窗口已关闭，请重新选择文件')
        return self.requests[key]

    def receive(self, key, name, chunks):
        if (not isinstance(name, str) or not name or len(name.encode()) > 255
                or name in ('.', '..') or re.search(r'[/\\\x00-\x1f]', name)):
            raise ValueError('文件名无效')
        with self.lock:
            request = self.get(key)
            if request.get('directory'):
                raise ValueError('请选择项目文件夹')
            if request['busy'] or len(request['files']) >= (100 if request['multiple'] else 1):
                raise ValueError('请选择允许数量的文件')
            request['busy'] = True
        directory = self.directory / key / str(uuid.uuid4())
        accepted = False
        try:
            directory.mkdir(parents=True, mode=0o700)
            path = directory / name
            size = 0
            with path.open('xb') as output:
                os.chmod(path, 0o600)
                for chunk in chunks:
                    size += len(chunk)
                    if size > LIMIT:
                        raise ValueError('每个文件不能超过 2 GB')
                    with self.lock:
                        if self.requests.get(key) is not request:
                            raise ValueError('上传已取消')
                    output.write(chunk)
            with self.lock:
                if self.requests.get(key) is not request:
                    raise ValueError('上传已取消')
                request['files'].append(str(path))
                accepted = True
            return dict(ok=True, name=name, size=size)
        finally:
            with self.lock:
                request['busy'] = False
            if not accepted:
                shutil.rmtree(directory, ignore_errors=True)

    def finish(self, key):
        with self.lock:
            request = self.get(key)
            if request['kind'] == 'image' or request['busy'] or not request['files']:
                raise ValueError('请先选择并传递文件')
            request['busy'] = True
        try:
            self.deliver(request, request['files'])
            with self.lock:
                if self.requests.get(key) is not request:
                    raise ValueError('上传已取消')
                del self.requests[key]
            # Applications can read files lazily. Keep bytes for this session.
            return {'ok': True}
        except Exception:
            self.cancel(key)
            raise

    def finish_image(self, key):
        with self.lock:
            request = self.get(key)
            if request['kind'] != 'image' or request['busy'] or len(request['files']) != 1:
                raise ValueError('图片没有完整收到')
            request['busy'] = True
        try:
            if image_context() != request['image_context']:
                raise ValueError('图片接收位置已变化，请重新粘贴')
            paste_files(request['files'], expected_context=request['image_context'])
            return {'ok': True}
        finally:
            self.cancel(key)

    def cancel(self, key, respond=True):
        with self.lock:
            request = self.requests.pop(key, None)
        # A completed request no longer owns the files the application may read.
        if request is None:
            return {'ok': True}
        if respond and request['kind'] in ('chooser', 'save'):
            self.deliver(request, None)
        shutil.rmtree(self.directory / key, ignore_errors=True)
        return {'ok': True}

    def choose_directory(self, key, path):
        with self.lock:
            request = self.get(key)
            if request['kind'] != 'chooser' or not request.get('directory'):
                raise ValueError('当前窗口没有请求文件夹')
            if request['busy']:
                raise ValueError('文件夹正在交给应用')
            if not isinstance(path, str) or not Path(path).is_absolute() or not Path(path).is_dir():
                raise ValueError('项目文件夹尚未连接，请重新打开项目')
            request['files'] = [path]
        return self.finish(key)


def deliver_callback(socket_path, value):
    address, browser = value.get('url', ''), value.get('browser', '')
    if (Path(socket_path) != DEFAULT_DESKTOP / 'files.sock'
            or not re.fullmatch(r'desktop-[0-9a-f]{24}', browser)
            or len(address) > 8192 or not re.fullmatch(r'claude://[^\s\x00-\x1f]+', address)):
        raise ValueError('Invalid desktop callback')
    source = DEFAULT_DESKTOP.parent / browser
    marker = source / 'login-desktop'
    if not (source / 'browser-only').is_file():
        raise ValueError('Invalid login browser')
    scope = DEFAULT_DESKTOP / 'account-scope'
    fields = scope.read_text().split() if scope.is_file() else []
    bound = len(fields) == 5 and browser == 'desktop-' + fields[4]
    if len(fields) >= 5 and not bound:
        raise ValueError('Desktop browser changed')
    pid = (DEFAULT_DESKTOP / 'app-pid').read_text().strip()
    if not pid.isdecimal():
        raise ValueError('Desktop session changed')
    if marker.is_file():
        pending = marker.read_text()
        marker.unlink()
        if pending != pid:
            raise ValueError('Desktop session changed')
    else:
        # Desktop can send email without opening a browser. Only its own
        # browser may return a magic link without a pending outbound request.
        url = urlsplit(address)
        if not bound or url.netloc != 'claude.ai' or url.path not in ('/magic-link', '/magic-link/'):
            raise ValueError('No pending desktop login')
    result = subprocess.run([URL_OPENER, '--stdin'], input=address.encode(),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    if result.returncode:
        raise ValueError('Desktop handoff failed')
    return {'ok': True}


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_args):
        pass

    def chunks(self):
        length = self.headers.get('Content-Length')
        if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
            while True:
                line = self.rfile.readline(128)
                if not line.endswith(b'\r\n'):
                    raise ValueError('文件传递中断')
                size = int(line.split(b';', 1)[0], 16)
                if size == 0:
                    if self.rfile.readline(128) != b'\r\n':
                        raise ValueError('文件传递格式无效')
                    return
                if size < 0 or size > LIMIT:
                    raise ValueError('每个文件不能超过 2 GB')
                while size:
                    data = self.rfile.read(min(65536, size))
                    if not data:
                        raise ValueError('文件传递中断')
                    size -= len(data)
                    yield data
                if self.rfile.read(2) != b'\r\n':
                    raise ValueError('文件传递格式无效')
        elif length is not None:
            remaining = int(length)
            if remaining < 0 or remaining > LIMIT:
                raise ValueError('每个文件不能超过 2 GB')
            while remaining:
                data = self.rfile.read(min(65536, remaining))
                if not data:
                    raise ValueError('文件传递中断')
                remaining -= len(data)
                yield data
        else:
            raise ValueError('缺少文件长度')

    def route(self):
        route = urlsplit(self.path)
        broker = self.server.broker
        try:
            if self.command == 'GET' and route.path == '/requests':
                result = broker.snapshot()
            elif self.command == 'POST' and route.path == '/upload':
                query = parse_qs(route.query)
                result = broker.receive(query.get('id', [''])[0], query.get('name', [''])[0], self.chunks())
            elif self.command == 'POST':
                data = bytearray()
                for chunk in self.chunks():
                    data.extend(chunk)
                    if len(data) > 65536:
                        raise ValueError('文件请求过大')
                value = json.loads(data or b'{}')
                if route.path == '/start':
                    extra = {}
                    if value.get('x') is not None or value.get('y') is not None:
                        x, y = value.get('x'), value.get('y')
                        if (isinstance(x, bool) or isinstance(y, bool)
                                or not isinstance(x, (int, float)) or not isinstance(y, (int, float))
                                or not math.isfinite(x) or not math.isfinite(y)
                                or not (0.0 <= x <= 1.0 and 0.0 <= y <= 1.0)):
                            raise ValueError('拖入位置无效')
                        extra.update(x=float(x), y=float(y))
                    result = broker.start(value.get('kind', 'paste'), **extra)
                elif route.path == '/appearance' and getattr(self.server, 'portal', None):
                    result = self.server.portal.set_appearance(value.get('variant', ''))
                elif route.path == '/finish':
                    result = broker.finish(value.get('id', ''))
                elif route.path == '/finish-image':
                    result = broker.finish_image(value.get('id', ''))
                elif route.path == '/cancel':
                    key = value.get('id', '')
                    if not re.fullmatch(r'[0-9a-f-]{36}', key):
                        raise ValueError('文件请求无效')
                    result = broker.cancel(key)
                elif route.path == '/directory':
                    result = broker.choose_directory(value.get('id', ''), value.get('path', ''))
                elif route.path == '/desktop-callback':
                    # Run inside the default Desktop's HOME, bus and mount
                    # namespace, where Electron can reach its singleton.
                    result = deliver_callback(self.server.server_address, value)
                elif route.path == '/open':
                    result = broker.open_path(value.get('path', ''), value.get('action', 'open'))
                elif route.path == '/open-claim':
                    result = broker.claim_open(value.get('id', ''))
                elif route.path == '/open-complete':
                    result = broker.complete_open(value.get('id', ''), value.get('error', ''))
                elif route.path == '/download-retry' and broker.downloads:
                    result = broker.downloads.retry(value.get('id', ''))
                else:
                    raise ValueError('文件操作无效')
            else:
                raise ValueError('文件操作无效')
            body, status = json.dumps(result).encode(), 200
        except Exception as error:
            body, status = str(error).encode(), 400
        self.send_response(status)
        self.send_header('Content-Type', 'application/json' if status == 200 else 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    do_GET = route
    do_POST = route


class FileServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def bind(lib, name, result, *args):
    function = getattr(lib, name)
    function.restype, function.argtypes = result, list(args)
    return function


class Portal:
    """GIO is already required by the desktop; no Python D-Bus package needed."""
    XML = '''<node><interface name="org.freedesktop.portal.FileChooser">
      <property name="version" type="u" access="read"/>
      <method name="OpenFile"><arg type="s" direction="in"/><arg type="s" direction="in"/>
        <arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
      <method name="SaveFile"><arg type="s" direction="in"/><arg type="s" direction="in"/>
        <arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
      </interface><interface name="org.freedesktop.portal.OpenURI">
      <property name="version" type="u" access="read"/>
      <method name="OpenDirectory"><arg type="s" direction="in"/><arg type="h" direction="in"/>
        <arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
      </interface><interface name="org.freedesktop.FileManager1">
      <method name="ShowItems"><arg type="as" direction="in"/><arg type="s" direction="in"/></method>
      <method name="ShowFolders"><arg type="as" direction="in"/><arg type="s" direction="in"/></method>
      </interface><interface name="org.freedesktop.portal.Settings">
      <property name="version" type="u" access="read"/>
      <method name="Read"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
      <method name="ReadOne"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
      <method name="ReadAll"><arg type="as" direction="in"/><arg type="a{sa{sv}}" direction="out"/></method>
      <signal name="SettingChanged"><arg type="s"/><arg type="s"/><arg type="v"/></signal>
      </interface><interface name="org.freedesktop.portal.Request">
      <method name="Close"/><signal name="Response"><arg type="u"/><arg type="a{sv}"/></signal>
      </interface></node>'''

    def __init__(self, broker):
        self.broker, self.objects = broker, {}
        self.color_scheme = initial_color_scheme()
        self.glib = C.CDLL(find_library('glib-2.0') or 'libglib-2.0.so.0')
        self.gio = C.CDLL(find_library('gio-2.0') or 'libgio-2.0.so.0')
        p, s, u = C.c_void_p, C.c_char_p, C.c_uint
        self.variant_parse = bind(self.glib, 'g_variant_parse', p, p, s, p, p, p)
        self.variant_print = bind(self.glib, 'g_variant_print', p, p, C.c_int)
        self.free = bind(self.glib, 'g_free', None, p)
        self.child = bind(self.glib, 'g_variant_get_child_value', p, p, C.c_size_t)
        self.n_children = bind(self.glib, 'g_variant_n_children', C.c_size_t, p)
        self.string = bind(self.glib, 'g_variant_get_string', s, p, p)
        self.boolean = bind(self.glib, 'g_variant_get_boolean', C.c_int, p)
        self.lookup = bind(self.glib, 'g_variant_lookup_value', p, p, s, p)
        self.unref = bind(self.glib, 'g_variant_unref', None, p)
        self.new_string = bind(self.glib, 'g_variant_new_string', p, s)
        self.new_path = bind(self.glib, 'g_variant_new_object_path', p, s)
        self.new_uint = bind(self.glib, 'g_variant_new_uint32', p, u)
        self.new_variant = bind(self.glib, 'g_variant_new_variant', p, p)
        self.new_entry = bind(self.glib, 'g_variant_new_dict_entry', p, p, p)
        self.new_tuple = bind(self.glib, 'g_variant_new_tuple', p, C.POINTER(p), C.c_size_t)
        self.new_array = bind(self.glib, 'g_variant_new_array', p, p, C.POINTER(p), C.c_size_t)
        self.type_new = bind(self.glib, 'g_variant_type_new', p, s)
        self.type_free = bind(self.glib, 'g_variant_type_free', None, p)
        self.connection = bind(self.gio, 'g_bus_get_sync', p, C.c_int, p, p)(2, None, None)
        if not self.connection:
            raise RuntimeError('桌面文件选择服务无法连接会话')
        call = bind(self.gio, 'g_dbus_connection_call_sync', p, p, s, s, s, s, p, p, u, C.c_int, p, p)
        name_reply = call(self.connection, b'org.freedesktop.DBus', b'/org/freedesktop/DBus', b'org.freedesktop.DBus',
                         b'RequestName', self.tuple(self.new_string(b'org.freedesktop.portal.Desktop'), self.new_uint(4)),
                         None, 0, 5000, None, None)
        if not name_reply:
            raise RuntimeError('桌面文件选择服务无法注册')
        code = self.child(name_reply, 0)
        code_value = bind(self.glib, 'g_variant_get_uint32', u, p)(code)
        self.unref(code)
        self.unref(name_reply)
        if code_value != 1:
            raise RuntimeError('已有其他桌面文件选择服务')
        name_reply = call(self.connection, b'org.freedesktop.DBus', b'/org/freedesktop/DBus', b'org.freedesktop.DBus',
                         b'RequestName', self.tuple(self.new_string(b'org.freedesktop.FileManager1'), self.new_uint(4)),
                         None, 0, 5000, None, None)
        if not name_reply:
            raise RuntimeError('本机文件打开服务无法注册')
        code = self.child(name_reply, 0)
        code_value = bind(self.glib, 'g_variant_get_uint32', u, p)(code)
        self.unref(code)
        self.unref(name_reply)
        if code_value != 1:
            raise RuntimeError('已有其他文件管理服务')
        self.reply = bind(self.gio, 'g_dbus_method_invocation_return_value', None, p, p)
        self.error = bind(self.gio, 'g_dbus_method_invocation_return_dbus_error', None, p, s, s)
        self.emit = bind(self.gio, 'g_dbus_connection_emit_signal', C.c_int, p, s, s, s, s, p, p)
        self.unregister = bind(self.gio, 'g_dbus_connection_unregister_object', C.c_int, p, u)
        self.register = bind(self.gio, 'g_dbus_connection_register_object', u, p, s, p, p, p, p, p)
        self.node = bind(self.gio, 'g_dbus_node_info_new_for_xml', p, s, p)(self.XML.encode(), None)
        self.interface = bind(self.gio, 'g_dbus_node_info_lookup_interface', p, p, s)
        method_type = C.CFUNCTYPE(None, p, s, s, s, s, p, p, p)
        property_type = C.CFUNCTYPE(p, p, s, s, s, s, p, p)
        self.method_callback = method_type(self.method)
        # Advertise FileChooser v4 so Electron/Chromium accepts the portal even
        # when callers pass defaultPath/current_folder instead of falling back to GTK.
        self.property_callback = property_type(lambda _conn, _sender, _path, interface, _prop, _err, _data:
                                               self.new_uint(2) if interface == SETTINGS_PORTAL.encode() else self.new_uint(4))
        class VTable(C.Structure):
            _fields_ = [('method', method_type), ('get', property_type), ('set', p), ('padding', p * 8)]
        self.vtable = VTable(self.method_callback, self.property_callback, None)
        if not self.register(self.connection, ROOT.encode(), self.interface(self.node, PORTAL.encode()), C.byref(self.vtable), None, None, None):
            raise RuntimeError('桌面文件选择接口无法注册')
        for object_path, interface in ((ROOT, 'org.freedesktop.portal.OpenURI'),
                                       (ROOT, SETTINGS_PORTAL),
                                       ('/org/freedesktop/FileManager1', 'org.freedesktop.FileManager1')):
            if not self.register(self.connection, object_path.encode(), self.interface(self.node, interface.encode()), C.byref(self.vtable), None, None, None):
                raise RuntimeError('本机文件打开接口无法注册')
        self.loop = bind(self.glib, 'g_main_loop_new', p, p, C.c_int)(None, False)

    def tuple(self, *values):
        return self.new_tuple((C.c_void_p * len(values))(*values), len(values))

    def array(self, signature, values):
        kind = self.type_new(signature.encode())
        try:
            return self.new_array(kind, (C.c_void_p * len(values))(*values), len(values))
        finally:
            self.type_free(kind)

    def option(self, options, name, default):
        value = self.lookup(options, name.encode(), b'b' if isinstance(default, bool) else b's')
        if not value:
            return default
        try:
            return bool(self.boolean(value)) if isinstance(default, bool) else self.string(value, None).decode()
        finally:
            self.unref(value)

    def set_appearance(self, variant):
        if not isinstance(variant, str) or variant not in COLOR_SCHEMES:
            raise ValueError('桌面主题无效')
        scheme = COLOR_SCHEMES[variant]
        self.color_scheme = scheme
        payload = self.tuple(
            self.new_string(APPEARANCE_NS.encode()),
            self.new_string(b'color-scheme'),
            self.new_variant(self.new_uint(scheme)),
        )
        self.emit(self.connection, None, ROOT.encode(), SETTINGS_PORTAL.encode(), b'SettingChanged', payload, None)
        return {'ok': True, 'color_scheme': scheme}

    def method(self, _connection, sender, path, interface, method, parameters, invocation, _data):
        try:
            if interface == SETTINGS_PORTAL.encode():
                if method in (b'Read', b'ReadOne'):
                    ns_val, key_val = self.child(parameters, 0), self.child(parameters, 1)
                    try:
                        namespace = self.string(ns_val, None).decode()
                        key = self.string(key_val, None).decode()
                    finally:
                        self.unref(ns_val)
                        self.unref(key_val)
                    if namespace != APPEARANCE_NS or key != 'color-scheme':
                        self.error(invocation, b'org.freedesktop.portal.Error.NotFound', b'Requested setting not found')
                        return
                    value = self.new_variant(self.new_uint(self.color_scheme))
                    self.reply(invocation, self.tuple(self.new_variant(value) if method == b'Read' else value))
                    return
                if method == b'ReadAll':
                    groups = self.child(parameters, 0)
                    patterns = []
                    try:
                        for index in range(self.n_children(groups)):
                            item = self.child(groups, index)
                            try:
                                patterns.append(self.string(item, None).decode())
                            finally:
                                self.unref(item)
                    finally:
                        self.unref(groups)
                    matches = (not patterns) or any(
                        p in ('', '*', APPEARANCE_NS) or (p.endswith('.*') and APPEARANCE_NS.startswith(p[:-1]))
                        for p in patterns
                    )
                    entries = []
                    if matches:
                        inner = self.array('{sv}', [
                            self.new_entry(self.new_string(b'color-scheme'), self.new_variant(self.new_uint(self.color_scheme)))
                        ])
                        entries.append(self.new_entry(self.new_string(APPEARANCE_NS.encode()), inner))
                    self.reply(invocation, self.tuple(self.array('{sa{sv}}', entries)))
                    return
                self.error(invocation, b'org.freedesktop.DBus.Error.UnknownMethod', b'Unknown method')
                return
            if method in (b'ShowItems', b'ShowFolders'):
                uris = self.child(parameters, 0)
                try:
                    count = bind(self.glib, 'g_variant_n_children', C.c_size_t, C.c_void_p)(uris)
                    if count > 32:
                        raise ValueError('一次最多打开 32 个位置')
                    for index in range(count):
                        uri = self.child(uris, index)
                        try:
                            self.broker.open_path(self.string(uri, None).decode(), 'reveal' if method == b'ShowItems' else 'open')
                        finally:
                            self.unref(uri)
                finally:
                    self.unref(uris)
                self.reply(invocation, self.tuple())
                return
            if method == b'Close':
                request = next((r for r in self.broker.requests.values() if r.get('handle') == path.decode() and r.get('sender') == sender.decode()), None)
                if request:
                    self.broker.cancel(request['id'], respond=False)
                    self.remove(request)
                self.reply(invocation, self.tuple())
                return
            title, options = self.child(parameters, 1), self.child(parameters, 2)
            try:
                directory = self.option(options, 'directory', False)
                token = self.option(options, 'handle_token', 'req_' + uuid.uuid4().hex)
                if not re.fullmatch(r'[A-Za-z0-9_]+', token):
                    raise ValueError('文件窗口标识无效')
                handle = ROOT + '/request/' + sender.decode().lstrip(':').replace('.', '_') + '/' + token
                if handle in self.objects:
                    raise ValueError('文件窗口已打开')
                object_id = self.register(self.connection, handle.encode(), self.interface(self.node, b'org.freedesktop.portal.Request'), C.byref(self.vtable), None, None, None)
                if not object_id:
                    raise ValueError('文件窗口无法打开')
                self.objects[handle] = object_id
                key = None
                try:
                    saving = method == b'SaveFile'
                    if method == b'OpenDirectory':
                        # The handle belongs to the caller's D-Bus message, not
                        # to this service's file descriptor table.
                        message = bind(self.gio, 'g_dbus_method_invocation_get_message', C.c_void_p, C.c_void_p)(invocation)
                        descriptors = bind(self.gio, 'g_dbus_message_get_unix_fd_list', C.c_void_p, C.c_void_p)(message)
                        index = bind(self.glib, 'g_variant_get_handle', C.c_int, C.c_void_p)(title)
                        fd = bind(self.gio, 'g_unix_fd_list_get', C.c_int, C.c_void_p, C.c_int, C.c_void_p)(descriptors, index, None) if descriptors else -1
                        if fd < 0:
                            raise ValueError('文件位置无法读取')
                        try:
                            key = self.broker.open_path(os.readlink('/proc/self/fd/' + str(fd)), 'reveal',
                                                       handle=handle, sender=sender.decode())['id']
                        finally:
                            os.close(fd)
                    else:
                        key = self.broker.start('save' if saving else 'chooser', self.option(options, 'multiple', False) and not directory,
                                          directory=directory,
                                          handle=handle, sender=sender.decode(), title=self.string(title, None).decode())['id']
                    if saving:
                        if not self.broker.downloads:
                            raise ValueError('下载服务不可用')
                        destination = self.broker.downloads.begin(self.option(options, 'current_name', '') or 'download')
                except Exception:
                    self.unregister(self.connection, self.objects.pop(handle))
                    if key:
                        self.broker.cancel(key, respond=False)
                    raise
                self.reply(invocation, self.tuple(self.new_path(handle.encode())))
                if saving:
                    # The user already requested a download. Stage bytes privately;
                    # the host save dialog is offered only after the writer finishes.
                    request = self.broker.get(key)
                    self.deliver(request, [destination])
                    del self.broker.requests[key]
            finally:
                self.unref(title)
                self.unref(options)
        except Exception as error:
            self.error(invocation, b'org.freedesktop.portal.Error.Failed', str(error).encode())

    def remove(self, request):
        object_id = self.objects.pop(request['handle'], None)
        if object_id:
            self.unregister(self.connection, object_id)

    def deliver(self, request, paths):
        if request['kind'] == 'drop':
            drop_files(paths, request.get('x'), request.get('y'))
            return
        if request['kind'] not in ('chooser', 'save', 'open'):
            paste_files(paths)
            return
        entries = []
        if paths is not None and request['kind'] != 'open':
            uris = self.array('s', [self.new_string(Path(path).as_uri().encode()) for path in paths])
            entries.append(self.new_entry(self.new_string(b'uris'), self.new_variant(uris)))
        response = self.tuple(self.new_uint(0 if paths is not None else (2 if request['kind'] == 'open' else 1)), self.array('{sv}', entries))
        if not self.emit(self.connection, request['sender'].encode(), request['handle'].encode(),
                         b'org.freedesktop.portal.Request', b'Response', response, None):
            raise ValueError('原文件窗口已关闭')
        self.remove(request)

    def run(self):
        bind(self.glib, 'g_main_loop_run', None, C.c_void_p)(self.loop)


def xdnd_uri_payloads(paths):
    uris = [Path(path).as_uri() for path in paths]
    return (
        ('\r\n'.join(uris) + '\r\n').encode('utf-8'),
        ('copy\n' + '\n'.join(uris)).encode('utf-8'),
    )


def drop_files(paths, x=None, y=None):
    process = subprocess.Popen([sys.executable, __file__, '--xdnd-drop'], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    payload = {'paths': list(paths)}
    if x is not None and y is not None:
        payload['x'] = float(x)
        payload['y'] = float(y)
    process.stdin.write(json.dumps(payload).encode())
    process.stdin.close()
    line = b''
    try:
        ready, _, _ = select.select([process.stdout], [], [], 10)
        if ready:
            line = process.stdout.readline()
    finally:
        process.stdout.close()
    if line == b'ok\n':
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.terminate()
        return
    if line == b'fallback\n':
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.terminate()
        paste_files(paths)
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
    raise ValueError('目标没有接收文件，请点击支持附件的输入框后重试')


def xdnd_drop(paths, x=None, y=None):
    """Deliver dropped files to the XdndAware X11 window at normalized (x, y)
    without writing to CLIPBOARD (which would round-trip via shared-clipboard)."""
    x11 = C.CDLL('libX11.so.6')
    p = C.c_void_p
    ul = C.c_ulong
    x11.XOpenDisplay.restype, x11.XOpenDisplay.argtypes = p, [C.c_char_p]
    x11.XCloseDisplay.restype, x11.XCloseDisplay.argtypes = C.c_int, [p]
    x11.XDefaultRootWindow.restype, x11.XDefaultRootWindow.argtypes = ul, [p]
    x11.XInternAtom.restype, x11.XInternAtom.argtypes = ul, [p, C.c_char_p, C.c_int]
    x11.XCreateSimpleWindow.restype, x11.XCreateSimpleWindow.argtypes = ul, [p, ul, C.c_int, C.c_int, C.c_uint, C.c_uint, C.c_uint, ul, ul]
    x11.XDestroyWindow.restype, x11.XDestroyWindow.argtypes = C.c_int, [p, ul]
    x11.XSelectInput.restype, x11.XSelectInput.argtypes = C.c_int, [p, ul, C.c_long]
    x11.XSetSelectionOwner.restype, x11.XSetSelectionOwner.argtypes = C.c_int, [p, ul, ul, ul]
    x11.XGetSelectionOwner.restype, x11.XGetSelectionOwner.argtypes = ul, [p, ul]
    x11.XSendEvent.restype, x11.XSendEvent.argtypes = C.c_int, [p, ul, C.c_int, C.c_long, p]
    x11.XChangeProperty.restype, x11.XChangeProperty.argtypes = C.c_int, [p, ul, ul, ul, C.c_int, C.c_int, p, C.c_int]
    x11.XGetWindowProperty.restype, x11.XGetWindowProperty.argtypes = (
        C.c_int, [p, ul, ul, C.c_long, C.c_long, C.c_int, ul, C.POINTER(ul), C.POINTER(C.c_int), C.POINTER(ul), C.POINTER(ul), C.POINTER(p)]
    )
    x11.XQueryTree.restype, x11.XQueryTree.argtypes = C.c_int, [p, ul, C.POINTER(ul), C.POINTER(ul), C.POINTER(C.POINTER(ul)), C.POINTER(C.c_uint)]
    x11.XTranslateCoordinates.restype, x11.XTranslateCoordinates.argtypes = C.c_int, [p, ul, ul, C.c_int, C.c_int, C.POINTER(C.c_int), C.POINTER(C.c_int), C.POINTER(ul)]
    x11.XFree.restype, x11.XFree.argtypes = C.c_int, [p]
    x11.XFlush.restype, x11.XFlush.argtypes = C.c_int, [p]
    x11.XPending.restype, x11.XPending.argtypes = C.c_int, [p]
    x11.XNextEvent.restype, x11.XNextEvent.argtypes = C.c_int, [p, p]
    x11.XConnectionNumber.restype, x11.XConnectionNumber.argtypes = C.c_int, [p]

    error_handler_type = C.CFUNCTYPE(C.c_int, p, p)
    x11.XSetErrorHandler.restype, x11.XSetErrorHandler.argtypes = p, [error_handler_type]
    ignore_errors = error_handler_type(lambda _dpy, _err: 0)
    x11.XSetErrorHandler(ignore_errors)

    class XWindowAttributes(C.Structure):
        _fields_ = [
            ('x', C.c_int), ('y', C.c_int), ('width', C.c_int), ('height', C.c_int),
            ('border_width', C.c_int), ('depth', C.c_int), ('visual', p), ('root', ul),
            ('c_class', C.c_int), ('bit_gravity', C.c_int), ('win_gravity', C.c_int),
            ('backing_store', C.c_int), ('backing_planes', ul), ('backing_pixel', ul),
            ('save_under', C.c_int), ('colormap', ul), ('map_installed', C.c_int),
            ('map_state', C.c_int), ('all_event_masks', C.c_long), ('your_event_mask', C.c_long),
            ('do_not_propagate_mask', C.c_long), ('override_redirect', C.c_int), ('screen', p),
        ]

    class XPropertyEvent(C.Structure):
        _fields_ = [
            ('type', C.c_int), ('serial', ul), ('send_event', C.c_int), ('display', p),
            ('window', ul), ('atom', ul), ('time', ul), ('state', C.c_int),
        ]

    class XClientMessageEvent(C.Structure):
        _fields_ = [
            ('type', C.c_int), ('serial', ul), ('send_event', C.c_int), ('display', p),
            ('window', ul), ('message_type', ul), ('format', C.c_int), ('l', C.c_long * 5),
        ]

    class XSelectionRequestEvent(C.Structure):
        _fields_ = [
            ('type', C.c_int), ('serial', ul), ('send_event', C.c_int), ('display', p),
            ('owner', ul), ('requestor', ul), ('selection', ul), ('target', ul),
            ('property', ul), ('time', ul),
        ]

    class XSelectionEvent(C.Structure):
        _fields_ = [
            ('type', C.c_int), ('serial', ul), ('send_event', C.c_int), ('display', p),
            ('requestor', ul), ('selection', ul), ('target', ul), ('property', ul), ('time', ul),
        ]

    class XEvent(C.Union):
        _fields_ = [
            ('type', C.c_int), ('xproperty', XPropertyEvent), ('xclient', XClientMessageEvent),
            ('xselectionrequest', XSelectionRequestEvent), ('xselection', XSelectionEvent),
            ('pad', C.c_long * 24),
        ]

    x11.XGetWindowAttributes.restype, x11.XGetWindowAttributes.argtypes = C.c_int, [p, ul, C.POINTER(XWindowAttributes)]

    dpy = x11.XOpenDisplay(None)
    if not dpy:
        raise RuntimeError('display unavailable')
    src = 0
    try:
        root = x11.XDefaultRootWindow(dpy)
        root_attr = XWindowAttributes()
        if not x11.XGetWindowAttributes(dpy, root, C.byref(root_attr)) or root_attr.width <= 0 or root_attr.height <= 0:
            raise RuntimeError('display unavailable')
        fx = 0.5 if x is None else max(0.0, min(1.0, float(x)))
        fy = 0.5 if y is None else max(0.0, min(1.0, float(y)))
        px = max(0, min(root_attr.width - 1, int(round(fx * (root_attr.width - 1)))))
        py = max(0, min(root_attr.height - 1, int(round(fy * (root_attr.height - 1)))))

        atom = lambda name: x11.XInternAtom(dpy, name, 0)
        xdnd_aware = atom(b'XdndAware')
        xdnd_proxy = atom(b'XdndProxy')
        xdnd_enter = atom(b'XdndEnter')
        xdnd_position = atom(b'XdndPosition')
        xdnd_status = atom(b'XdndStatus')
        xdnd_leave = atom(b'XdndLeave')
        xdnd_drop_msg = atom(b'XdndDrop')
        xdnd_finished = atom(b'XdndFinished')
        xdnd_selection = atom(b'XdndSelection')
        xdnd_action_copy = atom(b'XdndActionCopy')
        uri_list_atom = atom(b'text/uri-list')
        gnome_atom = atom(b'x-special/gnome-copied-files')
        targets_atom = atom(b'TARGETS')
        net_active_window = atom(b'_NET_ACTIVE_WINDOW')
        xa_atom, xa_window, xa_string = 4, 33, 31

        def prop_ulong(win, prop, req_type=0):
            actual_type, actual_fmt, nitems, bytes_after = ul(0), C.c_int(0), ul(0), ul(0)
            data = p(None)
            ok = x11.XGetWindowProperty(
                dpy, win, prop, 0, 1, 0, req_type,
                C.byref(actual_type), C.byref(actual_fmt), C.byref(nitems), C.byref(bytes_after), C.byref(data),
            )
            if ok != 0 or not data.value:
                return 0
            try:
                if actual_fmt.value == 32 and nitems.value >= 1:
                    return int(C.cast(data, C.POINTER(ul)).contents.value)
                return 0
            finally:
                x11.XFree(data)

        def aware_target(win):
            proxy = prop_ulong(win, xdnd_proxy, xa_window)
            if proxy and prop_ulong(proxy, xdnd_proxy, xa_window) == proxy:
                version = prop_ulong(proxy, xdnd_aware, xa_atom)
                if version >= 3:
                    return proxy, version
            version = prop_ulong(win, xdnd_aware, xa_atom)
            if version >= 3:
                return win, version
            return 0, 0

        def window_rect(win):
            attr = XWindowAttributes()
            if not x11.XGetWindowAttributes(dpy, win, C.byref(attr)) or attr.map_state != 2:
                return None
            if attr.width <= 0 or attr.height <= 0:
                return None
            rx, ry, child = C.c_int(0), C.c_int(0), ul(0)
            if not x11.XTranslateCoordinates(dpy, win, root, 0, 0, C.byref(rx), C.byref(ry), C.byref(child)):
                return None
            return rx.value, ry.value, attr.width, attr.height

        def find_target(parent, lx, ly, depth=0):
            if depth > 12:
                return None
            qroot, qparent, children, nchildren = ul(0), ul(0), C.POINTER(ul)(), C.c_uint(0)
            if not x11.XQueryTree(dpy, parent, C.byref(qroot), C.byref(qparent), C.byref(children), C.byref(nchildren)):
                return None
            try:
                for index in range(nchildren.value - 1, -1, -1):
                    child = int(children[index])
                    if child == src:
                        continue
                    attr = XWindowAttributes()
                    if not x11.XGetWindowAttributes(dpy, child, C.byref(attr)) or attr.map_state != 2:
                        continue
                    total_w = attr.width + 2 * attr.border_width
                    total_h = attr.height + 2 * attr.border_width
                    if not (attr.x <= lx < attr.x + total_w and attr.y <= ly < attr.y + total_h):
                        continue
                    inner_x = lx - attr.x - attr.border_width
                    inner_y = ly - attr.y - attr.border_width
                    deeper = find_target(child, inner_x, inner_y, depth + 1)
                    if deeper is not None:
                        return deeper
                    dest, version = aware_target(child)
                    if dest:
                        return dest, version, window_rect(child)
            finally:
                if children:
                    x11.XFree(children)
            return None

        src = x11.XCreateSimpleWindow(dpy, root, -10, -10, 1, 1, 0, 0, 0)
        x11.XSelectInput(dpy, src, 1 << 22)  # PropertyChangeMask

        found = find_target(root, px, py)
        if found is None:
            active = prop_ulong(root, net_active_window, xa_window)
            if active:
                dest, version = aware_target(active)
                rect = window_rect(active) if dest else None
                if dest and rect:
                    rx, ry, rw, rh = rect
                    px = max(rx, min(rx + rw - 1, px))
                    py = max(ry, min(ry + rh - 1, py))
                    found = (dest, version, rect)
        if found is None:
            print('fallback', flush=True)
            return

        target, target_version, target_rect = found
        version = min(5, int(target_version))
        uri_payload, gnome_payload = xdnd_uri_payloads(paths)
        uri_buf = C.create_string_buffer(uri_payload)
        gnome_buf = C.create_string_buffer(gnome_payload)
        targets_buf = (ul * 3)(targets_atom, uri_list_atom, gnome_atom)

        # Obtain an X11 server timestamp via PropertyNotify so XSetSelectionOwner
        # and XdndDrop use a real timestamp instead of CurrentTime (0).
        x11.XChangeProperty(dpy, src, xdnd_selection, xa_string, 8, 2, C.create_string_buffer(b''), 0)
        x11.XFlush(dpy)
        timestamp = 0
        fd = x11.XConnectionNumber(dpy)
        ts_deadline = time.monotonic() + 1.0
        while time.monotonic() < ts_deadline:
            while x11.XPending(dpy):
                ev = XEvent()
                x11.XNextEvent(dpy, C.byref(ev))
                if ev.type == 28 and ev.xproperty.window == src:  # PropertyNotify
                    timestamp = int(ev.xproperty.time)
                    break
            if timestamp:
                break
            select.select([fd], [], [], 0.02)

        x11.XSetSelectionOwner(dpy, xdnd_selection, src, timestamp)
        x11.XFlush(dpy)
        if int(x11.XGetSelectionOwner(dpy, xdnd_selection)) != int(src):
            raise RuntimeError('unable to own XdndSelection')

        def send_client(msg_type, d0, d1, d2, d3, d4):
            ev = XEvent()
            ev.xclient.type = 33
            ev.xclient.display = dpy
            ev.xclient.window = target
            ev.xclient.message_type = msg_type
            ev.xclient.format = 32
            for index, val in enumerate((d0, d1, d2, d3, d4)):
                ev.xclient.l[index] = val
            x11.XSendEvent(dpy, target, 0, 0, C.byref(ev))
            x11.XFlush(dpy)

        def answer_selection(req):
            if int(req.selection) != int(xdnd_selection):
                return False
            prop = req.property or req.target
            notify = XEvent()
            notify.xselection.type = 31
            notify.xselection.display = dpy
            notify.xselection.requestor = req.requestor
            notify.xselection.selection = req.selection
            notify.xselection.target = req.target
            notify.xselection.time = req.time
            served = False
            if int(req.target) == int(uri_list_atom):
                x11.XChangeProperty(dpy, req.requestor, prop, uri_list_atom, 8, 0, uri_buf, len(uri_payload))
                notify.xselection.property = prop
                served = True
            elif int(req.target) == int(gnome_atom):
                x11.XChangeProperty(dpy, req.requestor, prop, gnome_atom, 8, 0, gnome_buf, len(gnome_payload))
                notify.xselection.property = prop
                served = True
            elif int(req.target) == int(targets_atom):
                x11.XChangeProperty(dpy, req.requestor, prop, xa_atom, 32, 0, targets_buf, 3)
                notify.xselection.property = prop
            else:
                notify.xselection.property = 0
            x11.XSendEvent(dpy, req.requestor, 0, 0, C.byref(notify))
            x11.XFlush(dpy)
            return served

        def next_event(wait_seconds):
            if not x11.XPending(dpy):
                ready, _, _ = select.select([fd], [], [], max(0.0, wait_seconds))
                if not ready or not x11.XPending(dpy):
                    return None
            ev = XEvent()
            x11.XNextEvent(dpy, C.byref(ev))
            return ev

        send_client(xdnd_enter, src, version << 24, uri_list_atom, gnome_atom, 0)

        # Chromium/Electron fetches text/uri-list asynchronously on the first
        # XdndPosition and may reply XdndStatus(accepted=False) before Blink
        # finishes dragover. Retry XdndPosition briefly after fulfilling the
        # selection request so the target can report acceptance.
        accepted = False
        selection_served = False
        alt_px = px + 1 if (not target_rect or px + 1 < target_rect[0] + target_rect[2]) else max(0, px - 1)
        probes = [px, alt_px, px, alt_px, px]
        for attempt, probe_x in enumerate(probes):
            send_client(xdnd_position, src, 0, ((probe_x & 0xFFFF) << 16) | (py & 0xFFFF), timestamp, xdnd_action_copy)
            got_status = False
            step_deadline = time.monotonic() + (0.6 if attempt == 0 else 0.3)
            while time.monotonic() < step_deadline:
                ev = next_event(step_deadline - time.monotonic())
                if ev is None:
                    break
                if ev.type == 30:  # SelectionRequest
                    if answer_selection(ev.xselectionrequest):
                        selection_served = True
                elif ev.type == 33 and int(ev.xclient.message_type) == int(xdnd_status):
                    got_status = True
                    if ev.xclient.l[1] & 1:
                        accepted = True
                        break
                    if selection_served:
                        break
            if accepted:
                break
            if not got_status and not selection_served and attempt >= 1:
                break
            time.sleep(0.06)

        if not accepted:
            send_client(xdnd_leave, src, 0, 0, 0, 0)
            return

        send_client(xdnd_drop_msg, src, 0, timestamp, 0, 0)
        drop_served = False
        finished_ok = None
        finish_deadline = time.monotonic() + 5.0
        while time.monotonic() < finish_deadline:
            ev = next_event(finish_deadline - time.monotonic())
            if ev is None:
                break
            if ev.type == 30:
                if answer_selection(ev.xselectionrequest):
                    selection_served = True
                    drop_served = True
            elif ev.type == 33 and int(ev.xclient.message_type) == int(xdnd_finished):
                finished_ok = bool(ev.xclient.l[1] & 1) if version >= 5 else True
                break
        if finished_ok is True or (finished_ok is None and (selection_served or drop_served)):
            print('ok', flush=True)
    finally:
        if src:
            x11.XDestroyWindow(dpy, src)
        x11.XCloseDisplay(dpy)


def paste_files(paths, expected_context=None):
    process = subprocess.Popen([sys.executable, __file__, '--clipboard'], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    value = paths if expected_context is None else dict(paths=paths, image_context=expected_context)
    process.stdin.write(json.dumps(value).encode())
    process.stdin.close()
    try:
        ready, _, _ = select.select([process.stdout], [], [], 10)
        if not ready or process.stdout.readline() != b'ok\n':
            process.terminate()
            process.wait(timeout=3)
            raise ValueError('目标没有接收文件，请点击支持附件的输入框后重试')
    finally:
        process.stdout.close()


def clipboard(paths, expected_context=None):
    gtk, gdk, glib = (C.CDLL(name) for name in ('libgtk-3.so.0', 'libgdk-3.so.0', 'libglib-2.0.so.0'))
    p = C.c_void_p
    if not bind(gtk, 'gtk_init_check', C.c_int, p, p)(None, None):
        raise RuntimeError('display unavailable')
    atom = bind(gdk, 'gdk_atom_intern_static_string', p, C.c_char_p)
    set_data = bind(gtk, 'gtk_selection_data_set', None, p, p, C.c_int, p, C.c_int)
    flush = bind(gdk, 'gdk_flush', None)
    main = bind(gtk, 'gtk_main', None)
    quit_main = bind(gtk, 'gtk_main_quit', None)
    stop_type = C.CFUNCTYPE(C.c_int, p)
    timeout = bind(glib, 'g_timeout_add', C.c_uint, C.c_uint, stop_type, p)
    class Target(C.Structure):
        _fields_ = [('target', C.c_char_p), ('flags', C.c_uint), ('info', C.c_uint)]
    provide_type = C.CFUNCTYPE(None, p, p, C.c_uint, p)
    clear_type = C.CFUNCTYPE(None, p, p)
    if expected_context is not None:
        if len(paths) != 1 or image_context() != expected_context:
            raise ValueError('图片接收位置已变化，请重新粘贴')
        with open(paths[0], 'rb') as image:
            data = image.read(20 * 1024 * 1024 + 1)
        if len(data) > 20 * 1024 * 1024 or not data.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ValueError('PNG 图片无效')
        names, payloads = [b'image/png'], [data]
    else:
        names = [b'text/uri-list', b'x-special/gnome-copied-files']
        uris = [Path(path).as_uri() for path in paths]
        payloads = [('\r\n'.join(uris) + '\r\n').encode(), ('copy\n' + '\n'.join(uris)).encode()]
    buffers = [C.create_string_buffer(data) for data in payloads]
    acknowledged = False
    @stop_type
    def stop(_):
        quit_main()
        return 0
    @provide_type
    def provide(_clipboard, selection, info, _data):
        nonlocal acknowledged
        set_data(selection, atom(names[info]), 8, buffers[info], len(payloads[info]))
        flush()
        if not acknowledged:
            print('ok', flush=True)
            acknowledged = True
    @clear_type
    def clear(_clipboard, _data):
        timeout(10000, stop, None)
    targets = (Target * len(names))(*(Target(name, 0, index) for index, name in enumerate(names)))
    get = bind(gtk, 'gtk_clipboard_get', p, p)
    own = bind(gtk, 'gtk_clipboard_set_with_data', C.c_int, p, C.POINTER(Target), C.c_uint, provide_type, clear_type, p)
    if not own(get(atom(b'CLIPBOARD')), targets, len(names), provide, clear, None):
        raise RuntimeError('clipboard unavailable')
    flush()
    if expected_context is not None and image_context() != expected_context:
        raise ValueError('图片接收位置已变化，请重新粘贴')
    subprocess.run(['xdotool', 'key', '--clearmodifiers', 'ctrl+v'], check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    timeout(120000, stop, None)
    main()


def open_socket_path():
    runtime = os.environ.get('XDG_RUNTIME_DIR')
    if runtime:
        candidate = Path(runtime) / 'files.sock'
        if candidate.is_socket():
            return str(candidate)
    return '/run/desktop-session/files.sock'


def main():
    if len(sys.argv) == 3 and sys.argv[1] in ('--open', '--desktop-callback'):
        import http.client
        import socket
        callback = sys.argv[1] == '--desktop-callback'
        socket_path = str(DEFAULT_DESKTOP / 'files.sock') if callback else open_socket_path()
        class Connection(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect(socket_path)
        client = Connection('localhost', timeout=12 if callback else 5)
        try:
            if callback:
                runtime = Path(os.environ['XDG_RUNTIME_DIR']).resolve()
                route, payload = '/desktop-callback', {'url': sys.argv[2], 'browser': runtime.name}
            else:
                # Electron's folder fallback invokes `xdg-open .` with the target
                # directory as its cwd. Preserve the caller's cwd across the socket.
                path = sys.argv[2]
                if not path.startswith('file:'):
                    path = str(Path(path).resolve(strict=True))
                route, payload = '/open', {'path': path}
            client.request('POST', route, json.dumps(payload), {'Content-Type': 'application/json'})
            response = client.getresponse()
            data = response.read()
            if response.status != 200:
                raise ValueError(data.decode())
        finally:
            client.close()
        return
    if len(sys.argv) == 3 and sys.argv[1] == '--save-file':
        # Terminal attachments are independent of the graphical session.
        root = Path.home() / '.local/share/workbench/attachments/files'
        broker = Broker(root)
        key = broker.start()['id']
        try:
            def chunks():
                while data := sys.stdin.buffer.read(65536):
                    yield data
            broker.receive(key, sys.argv[2], chunks())
            print(json.dumps({'ok': True, 'path': broker.get(key)['files'][0]}))
        except BaseException:
            broker.cancel(key)
            raise
        return
    if sys.argv[1:] == ['--xdnd-drop']:
        value = json.load(sys.stdin)
        xdnd_drop(value['paths'], value.get('x'), value.get('y'))
        return
    if sys.argv[1:] == ['--clipboard']:
        value = json.load(sys.stdin)
        if isinstance(value, dict):
            clipboard(value['paths'], value['image_context'])
        else:
            clipboard(value)
        return
    runtime = Path(os.environ['XDG_RUNTIME_DIR'])
    directory = runtime / 'uploads'
    shutil.rmtree(directory, ignore_errors=True)
    from importlib.machinery import SourceFileLoader
    downloads = SourceFileLoader('cage_desktop_downloads', '/usr/local/lib/desktop-downloads.py').load_module()
    broker = Broker(directory, downloads=downloads.create_downloads(runtime))
    portal = Portal(broker)
    broker.deliver = portal.deliver
    socket = runtime / 'files.sock'
    socket.unlink(missing_ok=True)
    server = FileServer(str(socket), Handler)
    os.chmod(socket, 0o600)
    server.broker = broker
    server.portal = portal
    threading.Thread(target=server.serve_forever, daemon=True).start()
    portal.run()


if __name__ == '__main__':
    main()
