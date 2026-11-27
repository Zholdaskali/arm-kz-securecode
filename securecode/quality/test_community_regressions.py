"""Live regressions for pinned Community amendments; never executes Java."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from securecode.rules.community_rules import ROOT, INSTALLED, lock_data, rule_digests
from securecode.rules.community_patches import JWT_PATH, PATCH_ID, SQL_PATH, SQL_PATCH_ID, SPRING_PATH, SPRING_PATCH_ID, JDBC_PATH, JDBC_PATCH_ID, JDBC_RESOURCES_PATCH_ID, JDBC_PREPARED_PATCH_ID, JDBC_VARIABLE_PATCH_ID
from securecode.reporting.validate_reports import validate
from securecode.scanning.sast_engine import descriptor, check_report
from securecode.rules.community_patches import GCM_PATH, GCM_PATCH_ID

SUITES = {
    GCM_PATCH_ID: (GCM_PATH, ['gcm-decrypt']),
    JDBC_VARIABLE_PATCH_ID: (JDBC_PATH, ["jdbc-try-resources", "jdbc-prepared", "jdbc-variable"]),
    SPRING_PATCH_ID: (SPRING_PATH, ["spring-sql-allowlist"]),
    PATCH_ID: (JWT_PATH, ['jwt-overwrite']),
    SQL_PATCH_ID: (SQL_PATH, ['sql-constant-ternary', 'sql-constant-ternary-holdout']),
}


def suite_known_misses(baseline, name, rule_digest):
    known={key.split('/',1)[1]:value for key,value in baseline['known_misses'].items() if key.startswith(name+'/')}
    if known and baseline.get('suite_rule_sha256',{}).get(name)!=rule_digest:
        raise ValueError('Known miss baseline requires matching suite rule digest')
    return known


def assess_cases(raw, cases, source, known):
    counts=dict(tp=0,fn=0,fp=0,tn=0)
    known_misses=[];unexpected_misses=[];false_positives=[]
    for case in cases:
        hit=any(r['check_id']==case['rule'] and r['path'].endswith('/'+case['file']) for r in raw['results'])
        key=('tp' if case['unsafe'] else 'fp') if hit else ('fn' if case['unsafe'] else 'tn')
        counts[key]+=1
        if key=='fn':
            file=source/case['file']
            if case['file'] in known and not file.is_symlink() and file.is_file() and hashlib.sha256(file.read_bytes()).hexdigest()==known[case['file']]:
                known_misses.append(case['file'])
            else:unexpected_misses.append(case['file'])
        if key=='fp':false_positives.append(case['file'])
    failed=bool(unexpected_misses or false_positives)
    return dict(counts=counts,known_misses=known_misses,unexpected_misses=unexpected_misses,
                false_positives=false_positives,failed=failed,
                status='failed' if failed else 'known_limitations' if known_misses else 'passed')


def run():
    folder = ROOT / 'reports/community-regressions'
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / 'acceptance.json'
    output.unlink(missing_ok=True)
    try:
        rule_digests(['java'])
        lock = lock_data()
        if {p['id'] for p in lock.get('patches', [])} != set(SUITES):
            raise ValueError('Expected reviewed amendments not enabled')
        results = {}
        baseline=json.loads((ROOT/'config/opengrep-regression-baseline.json').read_text())
        if baseline['engine']!=descriptor() or baseline['rule_sha256']!=lock['files'][SQL_PATH]:
            raise ValueError('OpenGrep regression baseline needs review for new engine/rule')
        failed = False
        known_count = 0
        for patch_id, (config, names) in SUITES.items():
            counts = dict(tp=0, fn=0, fp=0, tn=0)
            suite_results = []
            common = ['docker', 'compose', 'run', '--rm', '-T', '--no-deps', 'semgrep', 'scan',
                      '--config', '/rules/community/' + config, '--taint-intrafile', '--max-memory', '1024']
            for name in names:
                expected = ROOT / 'tests/community-regressions' / name / 'expected.json'
                data = json.loads(expected.read_text())
                cases = [dict(c, rule=data['rule_id']) for c in data['cases']]
                target_dir = folder / name
                target_dir.mkdir(exist_ok=True)
                target = target_dir / 'semgrep.json'
                target.unlink(missing_ok=True)
                env = dict(os.environ, SOURCE_DIR=str(expected.parent), REPORTS_DIR=str(target_dir),
                           LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()))
                subprocess.run(common + ['--disable-nosem', '--strict', '--json', '--output', '/reports/semgrep.json', '/src'],
                               cwd=ROOT, env=env, check=True, capture_output=True, timeout=120)
                raw = json.loads(target.read_text()); validate('semgrep', raw); check_report(raw)
                if not {c['file'] for c in cases} <= {Path(p).name for p in raw['paths']['scanned']}:
                    raise ValueError('Incomplete regression coverage')
                known=suite_known_misses(baseline,name,lock['files'][config])
                assessment=assess_cases(raw,cases,expected.parent,known)
                found=assessment['counts']
                failed |= assessment['failed']
                known_count += len(assessment['known_misses'])
                for key in counts:
                    counts[key] += found[key]
                suite_results.append(dict(name=name, counts=found, assessment=assessment,
                    report_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                    fixture_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                                    for p in sorted(expected.parent.iterdir()) if p.is_file()}))
            # New amendment has independent paired fixtures; no pinned upstream author fixture yet.
            checks = []
            upstream_digest = None
            if patch_id not in (GCM_PATCH_ID, SPRING_PATCH_ID, JDBC_PATCH_ID, JDBC_RESOURCES_PATCH_ID, JDBC_PREPARED_PATCH_ID, JDBC_VARIABLE_PATCH_ID):
                upstream_path = config[:-5] + '.java'
                digest = lock['upstream_tests'][upstream_path]
                test = INSTALLED / 'upstream-tests' / upstream_path
                if test.is_symlink() or hashlib.sha256(test.read_bytes()).hexdigest() != digest:
                    raise ValueError('Upstream fixture differs from pinned bytes')
                result = subprocess.run(common + ['--test', '--json', '/rules/community/upstream-tests/' + upstream_path],
                                        cwd=ROOT, env=env, check=True, capture_output=True, timeout=120)
                author_target = folder / (patch_id + '-upstream.json')
                author_target.write_bytes(result.stdout)
                upstream = json.loads(result.stdout)
                checks = [c for r in upstream['results'].values() for c in r['checks'].values()]
                if not checks or not all(c['passed'] for c in checks) or upstream['config_with_errors'] or upstream['config_missing_tests']:
                    raise ValueError('Upstream regression failed')
                upstream_digest = hashlib.sha256(result.stdout).hexdigest()
            results[patch_id] = dict(counts=counts, suites=suite_results, upstream_checks=len(checks),
                                    rule_sha256=lock['files'][config],
                                    upstream_report_sha256=upstream_digest,
                                    upstream_fixture_status="not_pinned" if patch_id in (GCM_PATCH_ID, SPRING_PATCH_ID, JDBC_PATCH_ID, JDBC_RESOURCES_PATCH_ID, JDBC_PREPARED_PATCH_ID, JDBC_VARIABLE_PATCH_ID) else "passed")
            print('Community regression:', patch_id, counts)
        output.write_text(json.dumps(dict(status='failed' if failed else 'known_limitations' if known_count else 'passed',
                                          known_miss_count=known_count,engine=descriptor(), patches=results,
                                          source_commit=lock['commit']), indent=2) + '\n')
        print('Известные пропуски OpenGrep:', known_count, '; новые регрессии:', failed)
        return int(failed)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        output.write_text(json.dumps(dict(status='technical_error')) + '\n')
        print('Community regression: technical error; not accepted', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(run())
