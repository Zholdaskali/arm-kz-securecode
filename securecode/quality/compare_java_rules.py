"""Compare two Semgrep JSONs against OWASP Java labels; not an official scorecard."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re

from securecode.reporting.validate_reports import validate

COMMON_CATEGORIES = {'sqli', 'cmdi', 'pathtraver', 'xss', 'hash', 'crypto', 'weakrand', 'securecookie'}
CWE_CATEGORIES = {'89': 'sqli', '78': 'cmdi', '22': 'pathtraver', '23': 'pathtraver',
                  '36': 'pathtraver', '79': 'xss', '328': 'hash', '330': 'weakrand',
                  '338': 'weakrand', '614': 'securecookie', '326': 'crypto',
                  '90': 'ldapi', '643': 'xpathi', '501': 'trustbound'}


def categories(item):
    metadata = item.get('extra', {}).get('metadata', {})
    cwes = metadata.get('cwe', [])
    if isinstance(cwes, str):
        cwes = [cwes]
    numbers = set(re.findall(r'CWE-(\d+)\b', ' '.join(cwes)))
    result = {CWE_CATEGORIES[c] for c in numbers if c in CWE_CATEGORIES}
    if '327' in numbers:
        rule = item['check_id'].lower()
        result.add('hash' if any(word in rule for word in ('md5', 'sha1', 'sha-1', 'hash')) else 'crypto')
    return result


def expected_cases(path):
    result = {}
    for row in csv.reader(path.read_text().splitlines()):
        if not row or row[0].startswith('#'):
            continue
        if len(row) < 4 or row[2] not in ('true', 'false') or row[0] in result:
            raise ValueError('invalid benchmark labels')
        result[row[0]] = (row[1], row[2] == 'true')
    if not result:
        raise ValueError('empty benchmark labels')
    return result


def measure(raw, expected):
    validate('semgrep', raw)
    scanned = {Path(path).stem for path in raw['paths']['scanned']}
    if set(expected) - scanned:
        raise ValueError('not all benchmark cases were scanned')
    hits = set()
    for item in raw['results']:
        case = Path(item['path']).stem
        if case in expected and expected[case][0] in categories(item):
            hits.add(case)
    result, totals = {}, dict(tp=0, fn=0, fp=0, tn=0)
    for category in sorted({c for c, _ in expected.values()}):
        values = {key: [] for key in totals}
        for case, (cat, positive) in expected.items():
            if cat != category:
                continue
            key = ('tp' if positive else 'fp') if case in hits else ('fn' if positive else 'tn')
            values[key].append(case)
        included = category in COMMON_CATEGORIES
        result[category] = dict(values, included_in_common_comparison=included)
        if included:
            for key in totals:
                totals[key] += len(values[key])
    return dict(totals=totals, categories=result, cases=len(expected),
                findings_reported=len(raw['results']), scanned_files=len(raw['paths']['scanned']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--current-json', type=Path, required=True)
    parser.add_argument('--community-json', type=Path, required=True)
    parser.add_argument('--expected', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    expected = expected_cases(args.expected)
    result = dict(method='per-file category mapping via rule CWE metadata; NOT official OWASP scorecard',
        limitations=['category mapping is approximate', '8 common categories; other categories shown separately',
                     'signals outside expected category are not scored', 'no cross-tool deduplication'],
        expected_sha256=hashlib.sha256(args.expected.read_bytes()).hexdigest(), results={})
    for name, path in (('current', args.current_json), ('community', args.community_json)):
        raw = path.read_bytes()
        result['results'][name] = dict(measure(json.loads(raw), expected),
                                       report_sha256=hashlib.sha256(raw).hexdigest())
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    for name, info in result['results'].items():
        print(name, info['totals'])


if __name__ == '__main__':
    main()
