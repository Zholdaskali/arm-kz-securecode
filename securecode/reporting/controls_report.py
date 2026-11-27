"""Compatibility entry point for reporting.controls_report."""

import sys

from reporting import controls_report

if __name__ == '__main__':
    controls_report.main()
else:
    sys.modules[__name__] = controls_report
