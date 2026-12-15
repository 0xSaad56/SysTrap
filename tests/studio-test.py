"""Studio lifecycle and HTTP boundary regressions. Runs only benign fake engines."""
import asyncio
import hashlib
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from studio.runner import RunManager
from studio import server
from websockets.asyncio.server import serve
from websockets.asyncio.client import connect


class LifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.engine = self.root / 'engine'
        self.make_engine("print(json.dumps({'type':'init','root_pid':os.getpid()}),flush=True)\ntime.sleep(20)")
        self.manager = RunManager(self.root, self.engine, require_sandbox=False)

    def make_engine(self, source):
        self.engine.write_text('#!/usr/bin/python3\nimport os,sys,json,time,signal\n' + source + '\n')
        self.engine.chmod(0o700)

    async def asyncTearDown(self):
        await self.manager.close()
        self.temp.cleanup()

    async def wait_message(self, queue, kind, status=None):
        async with asyncio.timeout(4):
            while True:
                item = await queue.get()
                if item.get('type') == kind and (status is None or item.get('status') == status):
                    return item

    async def test_snapshot_is_frozen_at_sequence(self):
        self.manager.start({'target':str(self.engine)})
        queue = self.manager.subscribe()
        self.manager.run['metrics']['syscalls'] += 1
        self.manager._emit({'type':'event', 'syscall_nr':1})
        snapshot = await queue.get()
        event = await queue.get()
        self.assertEqual(snapshot['run']['metrics']['syscalls'], 0)
        self.assertGreater(event['sequence'], snapshot['sequence'])

    async def test_stderr_storage_failure_still_terminates(self):
        self.make_engine("signal.signal(signal.SIGTERM,signal.SIG_IGN)\nwhile True: os.write(2,b'x'*65536)")
        original = Path.open
        def fail_log(path, *args, **kwargs):
            if path.name == 'stderr.log':
                raise OSError('Injected log failure')
            return original(path, *args, **kwargs)
        with patch.object(Path, 'open', fail_log):
            self.manager.start({'target':str(self.engine)})
            await asyncio.wait_for(self.manager.task, 5)
        self.assertEqual(self.manager.run['status'], 'failed')
        self.assertIn('Injected log failure', self.manager.run['error'])

    async def test_manifest_failure_does_not_start_engine(self):
        with patch.object(self.manager, '_save', side_effect=OSError('Disk full')):
            with self.assertRaises(OSError):
                self.manager.start({'target':str(self.engine)})
        self.assertIsNone(self.manager.task)
        self.assertIsNone(self.manager._journal)
        self.assertEqual(self.manager.run['status'], 'failed')

    async def test_manifest_failure_during_stop_still_kills_engine(self):
        self.manager.start({'target':str(self.engine)})
        queue = self.manager.subscribe()
        await self.wait_message(queue, 'init')
        process = self.manager.process
        with patch.object(self.manager, '_save', side_effect=OSError('Disk full')):
            with self.assertRaises(OSError):
                await self.manager.stop()
            await asyncio.wait_for(self.manager.task, 5)
        self.assertIsNotNone(process.returncode)
        self.assertEqual(self.manager.run['status'], 'failed')
        self.assertTrue(self.manager.run['partial'])

    async def test_stop_bounds_inherited_pipe_drain(self):
        self.make_engine("child=os.fork()\nif child==0:\n os.setsid()\n time.sleep(30)\nelse:\n print(json.dumps({'type':'init','root_pid':child}),flush=True)\n time.sleep(30)")
        self.manager.start({'target':str(self.engine)})
        queue = self.manager.subscribe()
        message = await self.wait_message(queue, 'init')
        try:
            await asyncio.wait_for(self.manager.stop(), 9)
            self.assertEqual(self.manager.run['status'], 'stopped')
            self.assertTrue(self.manager.task.done())
        finally:
            import os, signal
            try: os.kill(message['root_pid'], signal.SIGKILL)
            except ProcessLookupError: pass

    async def test_journal_close_failure_still_notifies(self):
        self.manager.start({'target':str(self.engine)})
        queue = self.manager.subscribe()
        await self.wait_message(queue, 'init')
        journal = self.manager._journal
        broken = Mock(wraps=journal)
        broken.close.side_effect = OSError('Injected close failure')
        self.manager._journal = broken
        try:
            await self.manager.stop()
            self.assertEqual(self.manager.run['status'], 'failed')
            self.assertIn('Injected close failure', self.manager.run['error'])
            await self.wait_message(queue, 'status', 'failed')
        finally:
            journal.close()

    async def test_stop_stays_bound_to_original_task(self):
        old = asyncio.create_task(asyncio.sleep(0))
        replacement = asyncio.create_task(asyncio.sleep(30))
        self.manager.task = old
        async def finish_and_replace():
            await old
            self.manager.task = replacement
        try:
            with patch.object(self.manager, '_status'), patch.object(self.manager, '_terminate', side_effect=finish_and_replace):
                await asyncio.wait_for(self.manager.stop(), 1)
            self.assertFalse(replacement.done())
        finally:
            replacement.cancel()
            await asyncio.gather(replacement, return_exceptions=True)
            self.manager.task = None

    async def test_stop_over_same_websocket(self):
        with patch.object(server, 'manager', self.manager):
            async with serve(server.handle_ws_client, '127.0.0.1', 0) as service:
                port = service.sockets[0].getsockname()[1]
                async with connect(f'ws://127.0.0.1:{port}', origin=f'http://127.0.0.1:{server.HTTP_PORT}',
                                   additional_headers={'Cookie': f'systrap_session={server.SESSION_TOKEN}'}) as ws:
                    await ws.recv()  # snapshot
                    await ws.send(json.dumps({'action':'start','target':str(self.engine)}))
                    async with asyncio.timeout(4):
                        while json.loads(await ws.recv()).get('type') != 'init':
                            pass
                        await ws.send('{"action":"stop"}')
                        while json.loads(await ws.recv()).get('status') != 'stopped':
                            pass
                    self.assertTrue(self.manager.run['partial'])

    async def test_stderr_flood_does_not_block_completion(self):
        self.make_engine("sys.stderr.write('x' * 2000000)\nsys.stderr.flush()\nprint(json.dumps({'type':'complete','target_started':1,'score':0,'threat_level':'CLEAN','syscalls':1}),flush=True)")
        self.manager.start({'target':str(self.engine)})
        await asyncio.wait_for(self.manager.task, 5)
        self.assertEqual(self.manager.run['status'], 'completed')
        self.assertLessEqual(len(self.manager.run['stderr_tail']), 8192)
        log = self.root/'reports/runs'/self.manager.run['id']/'stderr.log'
        self.assertLessEqual(log.stat().st_size, 1048576)

    async def test_timeout_preserves_manifest(self):
        self.manager.start({'target':str(self.engine),'timeout_seconds':0.15})
        await asyncio.wait_for(self.manager.task, 4)
        self.assertEqual(self.manager.run['status'], 'timed_out')
        path = self.root/'reports/runs'/self.manager.run['id']/'manifest.json'
        self.assertTrue(json.loads(path.read_text())['partial'])

    async def test_concurrent_start_rejected(self):
        first = self.manager.start({'target':str(self.engine)})
        with self.assertRaisesRegex(ValueError, 'already running'):
            self.manager.start({'target':str(self.engine)})
        self.assertEqual(first, self.manager.run['id'])

    async def test_runs_do_not_overwrite(self):
        self.make_engine("print(json.dumps({'type':'complete','target_started':1,'score':0}),flush=True)")
        ids=[]
        for _ in range(2):
            ids.append(self.manager.start({'target':str(self.engine)}))
            await self.manager.task
        self.assertNotEqual(*ids)
        self.assertTrue(all((self.root/'reports/runs'/i/'manifest.json').exists() for i in ids))

    async def test_failure_is_not_clean_completion(self):
        self.make_engine("sys.stderr.write('cannot launch target')\nsys.exit(2)")
        self.manager.start({'target':str(self.engine)})
        await self.manager.task
        self.assertEqual(self.manager.run['status'], 'failed')
        self.assertIn('cannot launch',self.manager.run['stderr_tail'])

    async def test_reconnect_snapshot(self):
        q = self.manager.subscribe()
        self.manager.start({'target':str(self.engine)})
        await self.wait_message(q,'init')
        self.manager.unsubscribe(q)
        new = self.manager.subscribe()
        snapshot = await new.get()
        self.assertEqual(snapshot['run']['id'],self.manager.run['id'])
        self.assertEqual(snapshot['run']['status'],'running')

    async def test_timeout_with_continuous_output(self):
        self.make_engine("signal.signal(signal.SIGTERM, signal.SIG_IGN)\nwhile True:\n sys.stderr.write('x'*65536);sys.stderr.flush()\n print(json.dumps({'type':'event','syscall_nr':0}),flush=True)")
        self.manager.start({'target':str(self.engine),'timeout_seconds':0.15})
        await asyncio.wait_for(self.manager.task, 5)
        self.assertEqual(self.manager.run['status'], 'timed_out')

    async def test_target_setup_failure_is_failed(self):
        self.make_engine("print(json.dumps({'type':'complete','target_started':0,'score':0}),flush=True)")
        self.manager.start({'target':str(self.engine)})
        await self.manager.task
        self.assertEqual(self.manager.run['status'],'failed')

    async def test_missing_launch_evidence_is_failed(self):
        self.make_engine("print(json.dumps({'type':'complete'}),flush=True)")
        self.manager.start({'target':str(self.engine)})
        await self.manager.task
        self.assertEqual(self.manager.run['status'],'failed')

    async def test_stop_during_preparation(self):
        self.manager.start({'target':str(self.engine)})
        await self.manager.stop()
        await asyncio.wait_for(self.manager.task, 4)
        self.assertEqual(self.manager.run['status'],'stopped')

    async def test_invalid_controls(self):
        for extra in [{'net_mode':'bad'}, {'pace':'1'}, {'timeout_seconds':float('nan')}, {'args':'x'}, {'auto_spoof':'false'}]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.manager.start({'target':str(self.engine), **extra})

    async def test_slow_client_does_not_block_capture(self):
        self.make_engine("for i in range(1000): print(json.dumps({'type':'event','syscall':'read','syscall_nr':0}),flush=True)\nprint(json.dumps({'type':'complete','target_started':1,'score':0}),flush=True)")
        queue = self.manager.subscribe()
        self.manager.start({'target':str(self.engine)})
        await asyncio.wait_for(self.manager.task, 5)
        self.assertEqual(self.manager.run['status'], 'completed')
        self.assertEqual((await queue.get())['type'],'resync_required')
        events=self.root/'reports/runs'/self.manager.run['id']/'events.jsonl'
        self.assertEqual(sum(json.loads(l)['type']=='event' for l in events.read_text().splitlines()),1000)

    async def test_event_limit_preserves_partial_evidence(self):
        self.manager.max_events_bytes=1024
        self.make_engine("for i in range(100): print(json.dumps({'type':'event','narrative':'x'*100}),flush=True)\ntime.sleep(20)")
        self.manager.start({'target':str(self.engine)})
        await asyncio.wait_for(self.manager.task, 5)
        self.assertEqual(self.manager.run['status'],'failed')
        self.assertIn('storage limit',self.manager.run['error'])


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        (self.root/'static').mkdir();(self.root/'static/index.html').write_text('Studio')
        (self.root/'dumps').mkdir();self.payload=b'\x00\x7f\xffpayload'
        (self.root/'dumps/test.bin').write_bytes(self.payload)
        (self.root/'secret.txt').write_text('secret')
        self.patches=[patch.object(server,'PROJECT_ROOT',self.root),patch.object(server,'STATIC_DIR',self.root/'static')]
        for p in self.patches:p.start()
        self.http=server.ThreadingHTTPServer(('127.0.0.1',0),server.StudioHTTPHandler)
        self.portpatch=patch.object(server,'HTTP_PORT',self.http.server_port);self.portpatch.start()
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True);self.thread.start()

    def tearDown(self):
        self.http.shutdown();self.http.server_close();self.thread.join();self.portpatch.stop()
        for p in self.patches:p.stop()
        self.temp.cleanup()

    def request(self,path,method='GET',body=None,headers=None,authenticated=True):
        conn=http.client.HTTPConnection('127.0.0.1',self.http.server_port)
        h={'Cookie':f'systrap_session={server.SESSION_TOKEN}'} if authenticated else {}
        h.update(headers or {})
        conn.request(method,path,body,h);response=conn.getresponse();result=response.status,response.read(),dict(response.getheaders());conn.close();return result

    def test_download_matches_bytes(self):
        code,body,headers=self.request('/dumps/test.bin')
        self.assertEqual(code,200);self.assertEqual(body,self.payload)
        self.assertEqual(headers['Content-Disposition'],'attachment')

    def test_static_traversal_and_missing_are_not_index(self):
        for path in ['/../secret.txt','/%2e%2e/secret.txt','/missing.js','/api/unknown']:
            with self.subTest(path=path):self.assertEqual(self.request(path)[0],404)

    def test_symlink_escape_blocked(self):
        (self.root/'dumps/leak.bin').symlink_to(self.root/'secret.txt')
        self.assertEqual(self.request('/dumps/leak.bin')[0],404)

    def test_foreign_origin_and_host_rejected(self):
        self.assertEqual(self.request('/api/session',headers={'Origin':'https://evil.invalid'})[0],403)
        self.assertEqual(self.request('/',headers={'Host':'evil.invalid'})[0],403)

    def test_session_required(self):
        self.assertEqual(self.request('/api/presets',authenticated=False)[0],401)
        code,body,headers=self.request('/api/session',authenticated=False)
        self.assertEqual(code,200);self.assertIn('HttpOnly',headers['Set-Cookie'])

    def test_payload_range(self):
        code,body,_=self.request('/api/payload?path=dumps/test.bin&offset=2&length=3')
        data=json.loads(body);self.assertEqual(code,200);self.assertEqual(data['hex'],self.payload[2:5].hex())
        self.assertEqual(data['sha256'],hashlib.sha256(self.payload).hexdigest())

    def test_report_open_cannot_launch_arbitrary_file(self):
        code,_,_=self.request('/api/open-report','POST',json.dumps({'path':'secret.txt'}))
        self.assertEqual(code,400)

    def test_upload_limit_and_distinct_paths(self):
        self.assertEqual(self.request('/api/upload','POST',b'x',{'Content-Length':str(server.MAX_UPLOAD+1)})[0],413)
        first=json.loads(self.request('/api/upload','POST',b'#!/bin/sh\nexit 0',{'X-Filename':'a.sh'})[1])
        second=json.loads(self.request('/api/upload','POST',b'#!/bin/sh\nexit 0',{'X-Filename':'a.sh'})[1])
        self.assertNotEqual(first['path'],second['path'])

if __name__=='__main__': unittest.main()
