"""Compatibility entry point for reporting.render_project_assessment."""

import sys

from reporting import render_project_assessment

if __name__ == '__main__':
    render_project_assessment.main()
else:
    sys.modules[__name__] = render_project_assessment
