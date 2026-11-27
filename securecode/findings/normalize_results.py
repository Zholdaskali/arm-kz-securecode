"""Compatibility entry point for reporting.normalize_results."""

import sys

from reporting import normalize_results

if __name__ == '__main__':
    raise SystemExit(normalize_results.main())
else:
    sys.modules[__name__] = normalize_results
