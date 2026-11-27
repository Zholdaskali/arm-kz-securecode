"""Compatibility entry point for reporting.finding_guidance."""

import sys

from reporting import finding_guidance

sys.modules[__name__] = finding_guidance
