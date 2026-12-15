#!/usr/bin/env python3
"""Local Studio HTTP API and WebSocket transport. Run lifecycle lives in runner.py."""
import asyncio
import hashlib
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import json
import mimetypes
from pathlib import Path
import secrets
import threading
from urllib.parse import urlsplit, parse_qs, unquote
import uuid

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed
if __package__:
    from . import catalog
    from .runner import RunManager
else:
    import catalog
    from runner import RunManager

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = PROJECT_ROOT / 'studio' / 'static'
BIN_SYSTRAP = PROJECT_ROOT / 'bin' / 'systrap'
HTTP_PORT = 8765
WS_PORT = 8766
SESSION_TOKEN = secrets.token_urlsafe(32)
MAX_UPLOAD = 64 * 1024 * 1024
manager = RunManager(PROJECT_ROOT, BIN_SYSTRAP)


def allowed_origins():
    return {f'http://{host}:{HTTP_PORT}' for host in ('localhost', '127.0.0.1')}


def valid_cookie(value):
    try:
        cookie = SimpleCookie(value or '')
        return 'systrap_session' in cookie and secrets.compare_digest(cookie['systrap_session'].value, SESSION_TOKEN)
    except Exception:
        return False


def confined_path(root, value):
    path = (root / value).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError('File not found')
    return path


def artifact_path(value):
    path = (PROJECT_ROOT / value).resolve()
    roots = (PROJECT_ROOT / 'reports', PROJECT_ROOT / 'dumps')
    if not any(path.is_relative_to(root.resolve()) for root in roots):
        raise ValueError('Artifact not found')
    if not path.is_file() or path.suffix not in {'.bin', '.elf', '.json', '.jsonl', '.dot', '.html', '.log'}:
        raise ValueError('Artifact not found')
    return path


class StudioHTTPHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format, *args):
        pass

    def _allowed(self, session=True):
        hosts = {f'{host}:{HTTP_PORT}' for host in ('localhost', '127.0.0.1')}
        if self.headers.get('Host') not in hosts:
            self.send_json({'error': 'Invalid host'}, 403)
            return False
        origin = self.headers.get('Origin')
        if (origin and origin not in allowed_origins()) or self.headers.get('Sec-Fetch-Site') == 'cross-site':
            self.send_json({'error': 'Cross-origin requests are not allowed'}, 403)
            return False
        if session and not valid_cookie(self.headers.get('Cookie')):
            self.send_json({'error': 'Studio session required'}, 401)
            return False
        return True

    def send_json(self, data, code=200, cookie=False):
        body = json.dumps(data, ensure_ascii=True).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if cookie:
            self.send_header('Set-Cookie', f'systrap_session={SESSION_TOKEN}; HttpOnly; SameSite=Strict; Path=/')
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if self._allowed(False):
            self.send_response(405)
            self.end_headers()

    def _send_file(self, path, *, artifact=False):
        # Stream downloads rather than buffering potentially large extracted payloads.
        with path.open('rb') as stream:
            self.send_response(200)
            self.send_header('Content-Type', mimetypes.guess_type(str(path))[0] or 'application/octet-stream')
            self.send_header('Content-Length', str(path.stat().st_size))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Cache-Control', 'no-store')
            if artifact:
                if path.suffix == '.html':
                    self.send_header('Content-Security-Policy', "sandbox allow-scripts allow-modals; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:")
                else:
                    self.send_header('Content-Disposition', "attachment")
            self.end_headers()
            while chunk := stream.read(65536):
                self.wfile.write(chunk)

    def do_GET(self):
        parsed = urlsplit(self.path)
        route = unquote(parsed.path)
        if not self._allowed(session=route.startswith('/api/') and route != '/api/session' or route.startswith(('/reports/', '/dumps/'))):
            return
        query = parse_qs(parsed.query)
        def param(key, default=''):
            return query.get(key, [default])[0]
        try:
            if route == '/api/session':
                self.send_json({'success': True, 'protocol_version': 1, 'websocket_port': WS_PORT}, cookie=True)
            elif route == '/api/engine-status':
                caps = catalog.get_engine_caps()
                self.send_json({'success': bool(caps.get('available', True)), 'caps': caps})
            elif route == '/api/presets':
                self.send_json({'presets': catalog.scan_catalog()})
            elif route == '/api/scan-path':
                directory = (PROJECT_ROOT / param('dir')).resolve()
                if not directory.is_dir():
                    raise ValueError('Directory not found')
                self.send_json({'success': True, 'dir': str(directory), 'items': catalog.scan_catalog([directory])})
            elif route == '/api/file-info':
                target = (PROJECT_ROOT / param('path')).resolve()
                info = catalog.inspect_binary(target)
                if not info:
                    raise ValueError('File not found or unreadable')
                audit = catalog.run_rust_audit(target)
                meta = {**info['meta']}
                if audit and audit.get('success'):
                    meta['rust_audit'] = audit
                self.send_json({'success': True, 'meta': meta, 'item': info})
            elif route == '/api/payload':
                path = artifact_path(param('path'))
                if path.suffix not in ('.bin', '.elf'):
                    raise ValueError('Not a payload')
                offset = int(param('offset', '0'))
                length = int(param('length', '16384'))
                if offset < 0 or not 1 <= length <= 65536:
                    raise ValueError('Invalid byte range')
                sha = hashlib.sha256()
                with path.open('rb') as stream:
                    while chunk := stream.read(65536):
                        sha.update(chunk)
                    stream.seek(offset)
                    content = stream.read(length)
                meta = None
                sidecar = path.with_suffix('.meta.json')
                if sidecar.exists():
                    try:
                        meta = json.loads(artifact_path(str(sidecar)).read_text())
                    except (ValueError, OSError):
                        pass
                self.send_json({'path': str(path.relative_to(PROJECT_ROOT)), 'size': path.stat().st_size,
                                'offset': offset, 'sha256': sha.hexdigest(), 'hex': content.hex(), 'meta': meta})
            elif route == '/api/reports':
                files = (PROJECT_ROOT / 'reports').rglob('*.html')
                self.send_json({'reports': [{'name': f.name, 'path': str(f.relative_to(PROJECT_ROOT)), 'time': f.stat().st_mtime}
                                            for f in sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)]})
            elif route == '/api/runs':
                runs = []
                for path in (PROJECT_ROOT / 'reports' / 'runs').glob('*/manifest.json'):
                    try:
                        run = json.loads(path.read_text())
                        if run['status'] in ('preparing', 'running', 'stopping', 'finalizing') and (not manager.run or manager.run['id'] != run['id']):
                            run = {**run, 'status': 'interrupted', 'partial': True}
                        runs.append(run)
                    except (ValueError, KeyError, OSError):
                        continue
                self.send_json({'runs': sorted(runs, key=lambda r: r['started_at'], reverse=True)})
            elif route.startswith(('/reports/', '/dumps/')):
                self._send_file(artifact_path(route.lstrip('/')), artifact=True)
            elif route.startswith('/api/'):
                self.send_json({'error': 'Unknown API endpoint'}, 404)
            else:
                self._send_file(confined_path(STATIC_DIR, 'index.html' if route == '/' else route.lstrip('/')))
        except (ValueError, OSError) as exc:
            self.send_json({'success': False, 'error': str(exc)}, 404)

    def do_POST(self):
        if not self._allowed():
            return
        route = urlsplit(self.path).path
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            limit = MAX_UPLOAD if route == '/api/upload' else 8192
            if length < 0 or length > limit or self.headers.get('Transfer-Encoding'):
                self.send_json({'error': 'Invalid or oversized request'}, 413)
                return
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError('Incomplete request body')
            if route == '/api/upload':
                if not body:
                    raise ValueError('File is empty')
                filename = self.headers.get('X-Filename', 'target.bin')
                name = ''.join(c for c in filename if c.isascii() and (c.isalnum() or c in '._-'))[:120] or 'target.bin'
                path = PROJECT_ROOT / 'uploads' / f'{uuid.uuid4().hex}_{name}'
                path.parent.mkdir(exist_ok=True)
                with path.open('xb') as stream:
                    stream.write(body)
                path.chmod(0o700)
                rel = str(path.relative_to(PROJECT_ROOT))
                self.send_json({'success': True, 'path': rel, 'meta': catalog.get_file_metadata(str(path))})
            elif route == '/api/open-report':
                data = json.loads(body)
                path = artifact_path(data.get('path', ''))
                if path.suffix != '.html':
                    raise ValueError('Not an HTML report')
                self.send_json({'success': True, 'url': '/' + str(path.relative_to(PROJECT_ROOT))})
            else:
                self.send_json({'error': 'Unknown API endpoint'}, 404)
        except (ValueError, OSError, AttributeError) as exc:
            self.send_json({'success': False, 'error': str(exc)}, 400)


async def handle_ws_client(websocket):
    if websocket.request.headers.get('Origin') not in allowed_origins() or not valid_cookie(websocket.request.headers.get('Cookie')):
        await websocket.close(1008, 'Studio session required')
        return
    queue = manager.subscribe()
    async def send_messages():
        while True:
            message = await queue.get()
            await websocket.send(json.dumps(message))
            if message.get('type') == 'resync_required':
                await websocket.close(1013, 'Reconnect to synchronize')
                return
    sender = asyncio.create_task(send_messages())
    try:
        async for raw in websocket:
            try:
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError('Expected an object')
                action = data.get('action')
                if action in ('start', 'analyze'):
                    manager.start(data)
                elif action == 'stop':
                    if data.get('run_id') and (not manager.run or data['run_id'] != manager.run['id']):
                        raise ValueError('The selected run is no longer active')
                    await manager.stop()
                else:
                    raise ValueError('Unknown action')
            except (ValueError, TypeError, OSError) as exc:
                await websocket.send(json.dumps({'type': 'error', 'message': str(exc), 'run': manager.run}))
    except ConnectionClosed:
        pass
    finally:
        manager.unsubscribe(queue)
        sender.cancel()
        await asyncio.gather(sender, return_exceptions=True)


async def main_async():
    server = ThreadingHTTPServer(('127.0.0.1', HTTP_PORT), StudioHTTPHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        async with serve(handle_ws_client, '127.0.0.1', WS_PORT, origins=allowed_origins(), max_size=65536):
            print(f'SysTrap Studio: http://127.0.0.1:{HTTP_PORT}', flush=True)
            await asyncio.Future()
    finally:
        await manager.close()
        await asyncio.to_thread(server.shutdown)
        server.server_close()


if __name__ == '__main__':
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        pass
