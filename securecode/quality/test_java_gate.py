"""Live acceptance for reviewed Java rules; fixtures are never built or executed."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone
from securecode.rules.community_rules import ROOT, rule_digests, lock_data
from securecode.scanning.language_profiles import semgrep_arguments
from securecode.reporting.validate_reports import validate
from securecode.scanning.sast_engine import descriptor, check_report


def measure(raw, cases):
    counts = {}
    for case in cases:
        hit = any(row['check_id'] == case['rule'] and row['path'].endswith('/' + case['file']) for row in raw['results'])
        key = 'tp' if hit and case['unsafe'] else 'fp' if hit else 'fn' if case['unsafe'] else 'tn'
        result = counts.setdefault(case['rule'], dict(tp=0, fn=0, fp=0, tn=0))
        result[key] += 1
    return counts


def run():
    folder = ROOT / 'reports/java-gate-evaluation'
    folder.mkdir(parents=True, exist_ok=True)
    target = folder/'semgrep.json'
    target.unlink(missing_ok=True)
    summary = folder/'acceptance.json'
    summary.unlink(missing_ok=True)
    try:
        rule_digests(['java'])
        expected = ROOT/'tests/fixtures/java-gate/expected.json'
        cases = json.loads(expected.read_text())['cases']
        policy = json.loads((ROOT/'config/java-reviewed-gate.json').read_text())
        env = dict(os.environ,SOURCE_DIR=str(expected.parent),REPORTS_DIR=str(folder),
                   LOCAL_UID=str(os.getuid()),LOCAL_GID=str(os.getgid()))
        subprocess.run(['docker','compose','run','--rm','-T','--no-deps','semgrep',*semgrep_arguments(['java'])],
                       cwd=ROOT,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=600)
        raw = json.loads(target.read_text()); validate('semgrep',raw); check_report(raw)
        scanned={Path(p).name for p in raw['paths']['scanned']}
        if not {c['file'] for c in cases} <= scanned:
            raise ValueError('Incomplete fixture coverage')
        counts=measure(raw,cases)
        approved={r['id'] for r in policy['rules']}
        failed=any(r not in counts or counts[r]['fp'] or counts[r]['fn'] or not counts[r]['tp'] or not counts[r]['tn'] for r in approved)
        fixture_hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(expected.parent.glob('*')) if p.is_file()}
        result=dict(status='failed' if failed else 'passed',sast_engine=descriptor(),generated_at=datetime.now(timezone.utc).isoformat(),
                    upstream_commit=lock_data()['commit'],cases=len(cases),rules=counts,approved=sorted(approved),
                    fixture_sha256=fixture_hashes,report_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                    limitation='Finite synthetic cases; not a claim of zero production false positives. DES/RC4 are forbidden API policies, not confirmed exploits.')
        summary.write_text(json.dumps(result,indent=2)+'\n')
        for rule, count in counts.items():
            print(('BLOCKING' if rule in approved else 'REVIEW ONLY'),rule,count)
        return int(failed)
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        summary.write_text(json.dumps(dict(status='technical_error'))+'\n')
        print('Java gate acceptance: technical error; no successful acceptance',file=sys.stderr)
        return 2


if __name__=='__main__':
    sys.exit(run())
