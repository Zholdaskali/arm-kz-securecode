"""Compatibility entry point for reporting.dependency_coverage."""

import sys

from reporting import dependency_coverage

sys.modules[__name__] = dependency_coverage
