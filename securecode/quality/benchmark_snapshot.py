"""Repeat isolated snapshot preparation; never flush host caches or run application code."""
import argparse
import json
from pathlib import Path
import platform
import statistics
import sys
import tempfile
from time import monotonic

from securecode.scanning.source_snapshot import snapshot
from securecode.scanning.run_scan import source_from_config


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--runs', type=int, default=3)
    args = parser.parse_args()
    try:
        if not 1 <= args.runs <= 10:
            raise ValueError('runs must be between 1 and 10')
        source = source_from_config({'services': {'semgrep': {'volumes': [
            {'target': '/src', 'source': str(args.source)}]}}})
        workspace = args.workspace.resolve()
        if workspace == source or source in workspace.parents:
            raise ValueError('workspace must be outside source')
        workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        rows = []
        for index in range(args.runs):
            with tempfile.TemporaryDirectory(dir=workspace) as temp:
                started = monotonic()
                data = snapshot(source, Path(temp) / 'snapshot', workspace)
                elapsed = monotonic() - started
                cleanup_started = monotonic()
            rows.append(dict(index=index + 1, snapshot_seconds=elapsed,
                cleanup_seconds=monotonic() - cleanup_started, sha256=data['sha256'],
                files=data['files'], bytes=data['bytes']))
        identical = len({row['sha256'] for row in rows}) == 1
        print(json.dumps(dict(schema_version=1, python=platform.python_version(),
            platform=platform.system(), runs=rows, identical_snapshots=identical,
            median_snapshot_seconds=statistics.median(row['snapshot_seconds'] for row in rows),
            cache_state='uncontrolled; first run is not necessarily cold'), indent=2))
        return 0 if identical else 1
    except (OSError, ValueError):
        print('Benchmark failed: check source, workspace and snapshot budgets.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
