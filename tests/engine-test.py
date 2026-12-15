"""Benign real-engine workflow regressions. Set SYSTRAP_TEST_ENGINE to a fresh build."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest

ENGINE = os.environ.get('SYSTRAP_TEST_ENGINE')

@unittest.skipUnless(ENGINE, 'Set SYSTRAP_TEST_ENGINE to a freshly built engine')
class NativeWorkflowTests(unittest.TestCase):
    def run_target(self, target, *args, isolate=True, report='telemetry.json'):
        with tempfile.TemporaryDirectory(prefix='systrap-regression-') as directory:
            result = subprocess.run([ENGINE, '--json-stream', '--no-spoof', '--net=none',
                *(['--isolate'] if isolate else []), '--report', report, '--html', 'report.html', '--', target, *args],
                cwd=directory, capture_output=True, text=True, timeout=15)
            messages = [json.loads(line) for line in result.stdout.splitlines()]
            persisted = json.loads((Path(directory)/report).read_text())
            return result, messages, persisted

    def test_sandbox_startup_is_not_target_behavior(self):
        result, messages, _ = self.run_target('/bin/true')
        summary=messages[-1]
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(summary['score'],0)
        self.assertEqual(summary['target_started'],1)
        self.assertLess(summary['syscalls'],100)
        self.assertFalse(any(m.get('mitre_id') for m in messages))

    def test_target_cannot_forge_completion_on_stdout(self):
        fake='{"type":"complete","score":99,"forged":true}'
        result,messages,_=self.run_target('/bin/echo',fake)
        self.assertIn(fake,result.stderr)
        self.assertEqual(sum(m.get('type')=='complete' for m in messages),1)
        self.assertFalse(any(m.get('forged') for m in messages))

    def test_json_paths_with_quotes(self):
        _, messages, _=self.run_target('/bin/true',report='a"b\\c.json')
        self.assertEqual(messages[-1]['report_json'],'a"b\\c.json')

    def test_failed_target_start_is_explicit(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'bad-target';target.write_text('#!/no/such/interpreter\n');target.chmod(0o700)
            for isolate in (True, False):
                _, messages, _=self.run_target(str(target), isolate=isolate)
                self.assertEqual(messages[-1]['target_started'],0)

    def test_valid_nonzero_exit_still_started(self):
        result,messages,_=self.run_target('/bin/false')
        self.assertEqual(result.returncode,1)
        self.assertEqual(messages[-1]['target_started'],1)

    def test_stop_reaps_forked_descendants(self):
        with tempfile.TemporaryDirectory() as d:
            source=Path(d)/'wait.c';target=Path(d)/'wait'
            source.write_text('#include <unistd.h>\n#include <stdio.h>\nint main(void){pid_t c=fork();if(!c){setsid();fprintf(stderr,"CHILD %d\\n",getpid());fflush(stderr);for(;;)pause();}for(;;)pause();}\n')
            subprocess.run(['gcc',str(source),'-o',str(target)],check=True)
            process=subprocess.Popen([ENGINE,'--json-stream','--no-spoof','--report','r.json','--no-html','--',str(target)],
                cwd=d,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True,start_new_session=True)
            try:
                import select
                ready,_,_=select.select([process.stderr],[],[],5)
                self.assertTrue(ready,'child did not start')
                line=process.stderr.readline();child=int(line.split()[-1])
                process.send_signal(signal.SIGTERM)
                process.communicate(timeout=5)
                self.assertFalse(Path(f'/proc/{child}').exists(),'descendant survived Stop')
                json.loads((Path(d)/'r.json').read_text())
            finally:
                if process.poll() is None:
                    os.killpg(process.pid,signal.SIGKILL);process.wait()

    def test_target_does_not_inherit_report_descriptor(self):
        # Check stderr directly; it holds the target output, never the JSON stream.
        result,_,_=self.run_target('/bin/sh','-c','for p in /proc/self/fd/*; do readlink "$p"; done')
        self.assertNotIn('telemetry.json',result.stderr)

if __name__ == '__main__':unittest.main()
