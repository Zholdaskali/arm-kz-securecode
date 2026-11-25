import os,subprocess,tempfile,textwrap,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]


class DemoGateVariableTests(unittest.TestCase):
    def run_job(self,mode,profile='auto',scan_exit=0):
        config=(ROOT/'lab/security-demo/application/.gitlab-ci.yml').read_text()
        script=textwrap.dedent(config.split('    - |\n',1)[1].split('\n  artifacts:',1)[0])
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'bin').mkdir();tool=p/'bin/python3'
            tool.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TRACE"\ncase "$*" in *ci_scan.py*) exit "$SCAN_EXIT";; esac\nexit 0\n');tool.chmod(0o700)
            # Replace host PATH prefix only; all application commands remain unchanged.
            script=script.replace('export PATH="/usr/local/bin:/opt/homebrew/bin:$PATH"','export PATH="'+str(p/'bin')+':$PATH"')
            env=dict(os.environ,SECURECODE_GATE_MODE=mode,SECURECODE_SCAN_PROFILE=profile,PROFILE='fast',CI_PROJECT_DIR=str(p),TRACE=str(p/'trace'),SCAN_EXIT=str(scan_exit))
            r=subprocess.run(['sh','-c',script],cwd=p,env=env,capture_output=True,text=True)
            return r,(p/'trace').read_text() if (p/'trace').exists() else ''

    def test_mode_is_passed_and_blocking_exit_is_preserved(self):
        r,trace=self.run_job('high',scan_exit=1)
        self.assertEqual(r.returncode,1,r.stderr)
        self.assertIn('--mode high',trace)
        self.assertIn('--profile fast',trace)

    def test_reviewed_uses_full_and_invalid_mode_runs_no_scanner(self):
        r,trace=self.run_job('reviewed');self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('--profile full',trace)
        r,trace=self.run_job('typo');self.assertNotEqual(r.returncode,0);self.assertEqual(trace,'')

    def test_full_profile_can_be_requested_for_high(self):
        r,trace=self.run_job('high','full');self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('--profile full',trace)
