"""Compatibility entry point for reporting.render_report."""

import sys

from reporting import render_report

if __name__ == '__main__':
    render_report.main()
else:
    sys.modules[__name__] = render_report
