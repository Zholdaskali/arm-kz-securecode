"""Measure the whole pinned Java pack; never infer blocking policy from severity."""
import argparse
import hashlib
import json
from pathlib import Path

from securecode.rules.community_rules import ROOT, load_catalog, rule_digests
from securecode.quality.compare_java_rules import categories, expected_cases, measure
from securecode.reporting.validate_reports import validate


def canonical(rule):
    for prefix in ('rules.community.', 'rules.'):
        if rule.startswith(prefix):
            return rule[len(prefix):]
    return rule


def evaluate(rule_ids, expected, benchmark, projects, approved):
    rows = {}
    for rule in rule_ids:
        rows[rule] = dict(rule=rule, benchmark_tp_cases=0, benchmark_fp_cases=0,
                          benchmark_unscored_cases=0, benchmark_evidence='unmeasured',
                          project_findings={name: 0 for name in projects},
                          decision='reviewed_policy' if rule in approved else 'review')
    unknown = set()
    cases = {rule: {'tp': set(), 'fp': set(), 'unscored': set()} for rule in rows}
    for item in benchmark['results']:
        rule = canonical(item['check_id'])
        if rule not in rows:
            unknown.add(rule)
            continue
        name = Path(item['path']).stem
        label = expected.get(name)
        bucket = ('tp' if label[1] else 'fp') if label and label[0] in categories(item) else 'unscored'
        cases[rule][bucket].add(name)
    for rule, groups in cases.items():
        row = rows[rule]
        for key in ('tp', 'fp'):
            row['benchmark_' + key + '_cases'] = len(groups[key])
        for key in ('tp', 'fp'):
            other_cases = set().union(*(other[key] for name,other in cases.items() if name != rule))
            row['exclusive_' + key + '_cases'] = len(groups[key] - other_cases)
        row['benchmark_unscored_cases'] = len(groups['unscored'])
        row['benchmark_evidence'] = 'labeled' if groups['tp'] or groups['fp'] else 'unscored' if groups['unscored'] else 'unmeasured'
    states = {}
    for name, raw in projects.items():
        states[name] = dict(status='partial' if raw.get('errors') else 'reported_no_errors',
                            technical_errors=len(raw.get('errors', [])), findings=len(raw['results']),
                            classification='unlabeled; findings are not confirmed vulnerabilities')
        for item in raw['results']:
            rule = canonical(item['check_id'])
            if rule in rows:
                rows[rule]['project_findings'][name] += 1
            else:
                unknown.add(rule)
    return dict(rules=sorted(rows.values(), key=lambda r: (-r['benchmark_fp_cases'],r['rule'])),
                projects=states, unknown_rule_ids=sorted(unknown),
                limitation='Finite labeled benchmark; project findings unverified. No per-rule FN claimed: rules have different scopes.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--benchmark', type=Path, required=True)
    parser.add_argument('--expected', type=Path, required=True)
    parser.add_argument('--project', action='append', default=[], help='name=path-to-json; historical inputs retain their original limitations')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    rule_hashes = rule_digests(['java'])
    catalog = load_catalog()
    ids = sorted(k for k in catalog['rules'] if k.startswith('java.'))
    inputs = {}
    def read(path, allow_partial=False):
        raw = path.read_bytes()
        inputs[str(path)] = hashlib.sha256(raw).hexdigest()
        result = json.loads(raw)
        if not isinstance(result.get('errors'), list):
            raise ValueError('Missing scanner error status')
        # Analysis accepts partial project evidence, but preserves its error status.
        # Runtime report acceptance and merge gates are unchanged.
        validate('semgrep', dict(result, errors=[]) if allow_partial else result)
        if result.get('version') != '2.0.0':
            raise ValueError('Expected OpenGrep 2.0.0 report')
        return result
    benchmark = read(args.benchmark)
    if benchmark.get('errors'):
        raise ValueError('Benchmark has technical errors; not accepted')
    expected = expected_cases(args.expected)
    inputs[str(args.expected)] = hashlib.sha256(args.expected.read_bytes()).hexdigest()
    overall = measure(benchmark, expected)
    projects = {}
    for item in args.project:
        name, path = item.split('=', 1)
        if not name or name in projects:
            raise ValueError('Duplicate or empty project name')
        projects[name] = read(Path(path), allow_partial=True)
    policy_path = ROOT / 'config/java-reviewed-gate.json'
    policy = json.loads(policy_path.read_text())
    approved = {canonical(r['id']) for r in policy['rules']}
    result = evaluate(ids, expected, benchmark, projects, approved)
    if result['unknown_rule_ids']:
        raise ValueError('Reports contain rules absent from installed Java catalog')
    result.update(schema_version=1, rule_count=len(ids), rule_files_sha256=rule_hashes,
                  input_sha256=inputs, policy_sha256=hashlib.sha256(policy_path.read_bytes()).hexdigest(),
                  benchmark_overall={k:sum(len(c[k]) for c in overall['categories'].values()) for k in ('tp','fn','fp','tn')},
                  benchmark_cases=len(expected), project_input_notice='Saved reports; no claim they were rescanned with the current amendment.')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('Java rules:',len(ids),'; benchmark:',result['benchmark_overall'])
    for row in result['rules'][:10]:
        print(row['rule'], 'TP:',row['benchmark_tp_cases'],'FP:',row['benchmark_fp_cases'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
