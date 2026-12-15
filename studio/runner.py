"""Own one analysis at a time; persist evidence independently of browser clients."""
import asyncio
import copy
import json
import math
import os
from pathlib import Path
import signal
import time
import uuid
from collections import deque

PROTOCOL_VERSION = 1
ACTIVE_STATES = {'preparing', 'running', 'stopping', 'finalizing'}


class RunManager:
    def __init__(self, root, engine, *, require_sandbox=True, max_events_bytes=128 * 1024 * 1024):
        self.root = Path(root).resolve()
        self.engine = Path(engine)
        self.require_sandbox = require_sandbox
        self.max_events_bytes = max_events_bytes
        self.task = None
        self.process = None
        self.run = None
        self.subscribers = set()
        self.recent = deque(maxlen=256)
        self.sequence = 0
        self.stop_reason = None
        self._journal = None
        self._journal_bytes = 0

    def subscribe(self):
        queue = asyncio.Queue(maxsize=512)
        self.subscribers.add(queue)
        queue.put_nowait({'type': 'snapshot', 'protocol_version': PROTOCOL_VERSION,
                          'run': copy.deepcopy(self.run), 'events': copy.deepcopy(list(self.recent)),
                          'sequence': self.sequence})
        return queue

    def unsubscribe(self, queue):
        self.subscribers.discard(queue)

    def _save(self):
        path = self.root / 'reports' / 'runs' / self.run['id'] / 'manifest.json'
        temporary = path.with_suffix('.tmp')
        temporary.write_text(json.dumps(self.run, ensure_ascii=True), encoding='utf-8')
        temporary.replace(path)

    def _emit(self, message):
        self.sequence += 1
        item = {**message, 'protocol_version': PROTOCOL_VERSION,
                'run_id': self.run['id'], 'sequence': self.sequence}
        encoded = json.dumps(item, ensure_ascii=True) + '\n'
        if self._journal:
            if self._journal_bytes + len(encoded) > self.max_events_bytes:
                raise RuntimeError('Event storage limit reached; analysis stopped to preserve existing evidence')
            self._journal.write(encoded)
            self._journal.flush()
            self._journal_bytes += len(encoded)
        if item['type'] == 'event':
            self.recent.append(item)
        for queue in tuple(self.subscribers):
            if queue.full():
                # Never stall capture on a slow browser. Reconnect restores the snapshot;
                # the complete event history remains on disk.
                self.subscribers.discard(queue)
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait({'type': 'resync_required', 'run_id': self.run['id']})
            else:
                queue.put_nowait(item)

    def _status(self, state, **fields):
        self.run = {**self.run, 'status': state, **fields}
        try:
            self._save()
        except OSError as exc:
            self.run.update(status='failed', partial=True, error=f'Cannot persist run: {exc}')
            if state in ACTIVE_STATES:
                raise
            state = 'failed'
        self._emit({'type': 'status', 'status': state, 'run': self.run})

    def start(self, request):
        if self.task and not self.task.done():
            raise ValueError('An analysis is already running. Stop it before starting another.')
        target_value = request.get('target')
        if not isinstance(target_value, str) or not target_value or '\0' in target_value:
            raise ValueError('Choose a valid target path')
        target = Path(target_value)
        target = (self.root / target).resolve() if not target.is_absolute() else target.resolve()
        if not target.is_file() or not os.access(target, os.X_OK):
            raise ValueError('Target must be an existing executable file')
        if not self.engine.is_file() or not os.access(self.engine, os.X_OK):
            raise ValueError('Analysis engine is unavailable; build SysTrap first')
        import shutil
        if self.require_sandbox and not shutil.which('bwrap'):
            raise ValueError('Bubblewrap is required for Studio analysis')
        mode = request.get('net_mode', 'monitor')
        if mode not in ('none', 'monitor', 'full'):
            raise ValueError('Invalid network mode')
        delay = request.get('delay_ms', request.get('pace', 0))
        if type(delay) is not int or not 0 <= delay <= 1000:
            raise ValueError('Execution delay must be an integer from 0 to 1000 ms')
        timeout = request.get('timeout_seconds', 120)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 3600:
            raise ValueError('Timeout must be greater than zero and at most 3600 seconds')
        args = request.get('args', [])
        if not isinstance(args, list) or len(args) > 64 or any(not isinstance(a, str) or '\0' in a for a in args) or sum(map(len, args)) > 32768:
            raise ValueError('Invalid target arguments')
        auto_spoof = request.get('auto_spoof', True)
        if type(auto_spoof) is not bool:
            raise ValueError('auto_spoof must be a boolean')
        run_id = uuid.uuid4().hex
        directory = self.root / 'reports' / 'runs' / run_id
        (directory / 'dumps').mkdir(parents=True)
        rel = directory.relative_to(self.root)
        self.run = {'id': run_id, 'target': str(target), 'name': target.name,
                    'args': args, 'status': 'preparing', 'started_at': time.time(),
                    'net_mode': mode, 'auto_spoof': auto_spoof, 'timeout_seconds': timeout,
                    'report_json': str(rel / 'telemetry.json'),
                    'report_html': str(rel / 'report.html'), 'event_count': 0,
                    'metrics': {'syscalls': 0, 'evasions': 0, 'payloads': 0, 'threats': 0, 'score': 0, 'threat_level': 'CLEAN'}}
        self.sequence = 0
        self.recent.clear()
        self.stop_reason = None
        self._journal_bytes = 0
        self._journal = (directory / 'events.jsonl').open('w', encoding='utf-8')
        cmd = [str(self.engine), '--json-stream', '--report', self.run['report_json'],
               '--html', self.run['report_html'], '--dumps-dir', str(rel / 'dumps'), f'--net={mode}']
        if self.require_sandbox:
            cmd.append('--isolate')
        if not auto_spoof:
            cmd.append('--no-spoof')
        if delay:
            cmd.extend(['--delay', str(delay)])
        cmd.extend(['--', str(target), *args])
        try:
            self._status('preparing')
        except OSError:
            self._journal.close()
            self._journal = None
            raise
        self.task = asyncio.create_task(self._execute(cmd, directory, timeout))
        return self.run['id']

    async def _terminate(self):
        process = self.process
        if process is None:
            return
        # The engine gets a chance to finalize partial reports. Kill the session
        # group afterwards too, including any children surviving the engine.
        if process.returncode is None:
            try:
                process.send_signal(signal.SIGTERM)
                await asyncio.wait_for(process.wait(), 1.5)
            except (ProcessLookupError, TimeoutError):
                pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(), 2)
        except TimeoutError:
            pass  # Bound cleanup even if an inherited pipe remains open.

    async def stop(self, reason='stopped'):
        task = self.task
        if not task or task.done():
            return
        try:
            if self.stop_reason is None:
                self.stop_reason = reason
                self._status('stopping')
        finally:
            await self._terminate()
            try:
                await asyncio.wait_for(asyncio.shield(task), 2)
            except TimeoutError:
                task.cancel()
                await task

    async def close(self):
        await self.stop()
        if self.task:
            await self.task

    async def _execute(self, cmd, directory, timeout):
        complete = None
        error_tail = bytearray()
        readers = []
        drains = None
        async def read_events():
            nonlocal complete
            async for line in self.process.stdout:
                try:
                    message = json.loads(line)
                except (ValueError, UnicodeError):
                    continue
                if not isinstance(message, dict):
                    continue
                kind = message.get('type')
                if kind == 'complete':
                    complete = message
                elif kind == 'init':
                    self._emit(message)
                    if not self.stop_reason and not message.get('isolate'):
                        self._status('running', root_pid=message.get('root_pid'))
                elif kind == 'event':
                    if message.get('syscall') == 'target_start' and not self.stop_reason:
                        self._status('running', root_pid=message.get('pid'))
                    self.run['event_count'] += 1
                    metrics = self.run['metrics']
                    if not message.get('is_exit') and message.get('syscall_nr', -1) >= 0:
                        metrics['syscalls'] += 1
                    metrics['evasions'] += bool(message.get('is_spoof'))
                    metrics['payloads'] += bool(message.get('is_dump'))
                    metrics['threats'] += bool(message.get('mitre_id'))
                    if message.get('threat_score', 0) >= metrics['score']:
                        metrics['score'] = message.get('threat_score', 0)
                        metrics['threat_level'] = message.get('threat_level') or metrics['threat_level']
                    self._emit(message)
        async def read_errors():
            written = 0
            with (directory / 'stderr.log').open('wb') as log:
                while chunk := await self.process.stderr.read(65536):
                    error_tail.extend(chunk)
                    del error_tail[:-8192]
                    remaining = max(0, 1024 * 1024 - written)
                    log.write(chunk[:remaining])
                    written += min(len(chunk), remaining)
        terminal = 'failed'
        failure = None
        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd, cwd=self.root, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, start_new_session=True, limit=256 * 1024)
            readers = [asyncio.create_task(read_events()), asyncio.create_task(read_errors())]
            if self.stop_reason:
                await self._terminate()
            drains = asyncio.gather(*readers)
            try:
                async with asyncio.timeout(timeout):
                    await asyncio.shield(drains)
                    await self.process.wait()
            except TimeoutError:
                self.stop_reason = 'timed_out'
                await self._terminate()
                await asyncio.wait_for(asyncio.shield(drains), 2)
            if self.stop_reason:
                terminal = self.stop_reason
            elif complete is not None and complete.get('target_started') == 1:
                self._status('finalizing')
                terminal = 'completed'
            else:
                failure = 'Target did not start' if complete is not None else 'Engine exited without a completion record'
        except asyncio.CancelledError:
            terminal = self.stop_reason or 'stopped'
            await self._terminate()
        except Exception as exc:
            failure = str(exc)
            # Failed evidence writers must not leave either subprocess pipe blocked.
            if self.process:
                async def discard_output(stream):
                    while await stream.read(65536):
                        pass
                for reader, stream in zip(readers[:2], (self.process.stdout, self.process.stderr)):
                    if reader.done():
                        readers.append(asyncio.create_task(discard_output(stream)))
            await self._terminate()
        finally:
            for reader in readers:
                if not reader.done():
                    reader.cancel()
            if readers:
                await asyncio.gather(*readers, return_exceptions=True)
            if drains is not None:
                await asyncio.gather(drains, return_exceptions=True)
            if self.process is not None:
                # asyncio.Process exposes no public close(). Explicitly release
                # pipe transports after bounded draining, including inherited
                # descriptors held open by a detached descendant.
                self.process._transport.close()
            self.process = None
            # Persist the terminal manifest even if the evidence volume limit fired.
            if self._journal:
                try:
                    self._journal.close()
                except OSError as exc:
                    terminal = 'failed'
                    failure = failure or f'Cannot close event journal: {exc}'
                finally:
                    self._journal = None
            summary = complete or {}
            if summary:
                self.run['summary'] = summary
            if error_tail:
                self.run['stderr_tail'] = error_tail.decode('utf-8', errors='replace')
            self._status(terminal, finished_at=time.time(), error=failure,
                         partial=terminal != 'completed')
            if self.run['status'] == 'completed':
                self._emit({**summary, 'status': terminal})
