"""Check source correspondence in Metis review SARIF; never certify security."""
import argparse
import json
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit


MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def _source(root, uri):
    if not isinstance(uri, str) or not uri:
        raise ValueError('unsafe_source_path')
    parsed = urlsplit(uri)
    uri = unquote(parsed.path)
    relative = PurePosixPath(uri)
    if (parsed.scheme or parsed.netloc or parsed.query or parsed.fragment or
            relative.is_absolute() or '..' in relative.parts or '\\' in uri):
        raise ValueError('unsafe_source_path')
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError('unsafe_source_path')
    if not path.is_file():
        raise ValueError('missing_source')
    if path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError('source_too_large')
    return relative.as_posix(), path.read_text(encoding='utf-8').splitlines()


def check_review_evidence(report, source_root):
    if (not isinstance(report, dict) or report.get('version') != '2.1.0' or
            not isinstance(report.get('runs'), list) or not report['runs']):
        raise ValueError('Expected SARIF 2.1.0 with nonempty runs')
    root = Path(source_root).resolve(strict=True)
    issues = []
    count = 0
    for run in report['runs']:
        if not isinstance(run, dict) or not isinstance(run.get('results'), list):
            raise ValueError('Expected explicit SARIF results array')
        for finding in run['results']:
            if not isinstance(finding, dict):
                raise ValueError('Expected SARIF finding object')
            count += 1
            reasons = []
            properties = finding.get('properties', {})
            anchor = properties.get('anchor', {}) if isinstance(properties, dict) else {}
            if not isinstance(anchor, dict) or anchor.get('confidence') != 'exact':
                reasons.append('unresolved_anchor')
                anchor = anchor if isinstance(anchor, dict) else {}
            locations = finding.get('locations')
            if not isinstance(locations, list) or not locations:
                reasons.append('missing_location')
                locations = []
            for location in locations:
                try:
                    physical = location['physicalLocation']
                    uri, lines = _source(root, physical['artifactLocation']['uri'])
                    region = physical['region']
                    start = region['startLine']
                    end = region.get('endLine', start)
                    if (type(start) is not int or type(end) is not int or
                            not 1 <= start <= end <= len(lines)):
                        reasons.append('invalid_region')
                        continue
                    if (anchor.get('file_path') != uri or anchor.get('start_line') != start or
                            anchor.get('end_line') != end):
                        reasons.append('anchor_region_mismatch')
                    snippet = region.get('snippet', {}).get('text')
                    if not isinstance(snippet, str) or not snippet:
                        reasons.append('missing_snippet')
                    elif snippet.splitlines() != lines[start - 1:end]:
                        reasons.append('snippet_mismatch')
                except ValueError as exc:
                    reasons.append(str(exc) if str(exc) in
                                   ('unsafe_source_path', 'missing_source', 'source_too_large')
                                   else 'invalid_source')
                except (KeyError, TypeError, AttributeError, OSError):
                    reasons.append('invalid_location')
            if reasons:
                issues.append({'finding': count, 'reasons': sorted(set(reasons))})
    return {'status': ('needs_review' if issues else
                       'evidence_checked' if count else 'no_findings_reported'),
            'security_verified': False, 'findings_reported': count, 'issues': issues}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.report.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError('Report exceeds size limit')
        result = check_review_evidence(json.loads(args.report.read_text(encoding='utf-8')), args.source)
    except (ValueError, OSError):
        result = {'status':'error','security_verified':False,
                  'reason':'Unable to validate review SARIF and source snapshot'}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2 if result['status'] in ('error', 'needs_review') else 0


if __name__ == '__main__':
    raise SystemExit(main())
