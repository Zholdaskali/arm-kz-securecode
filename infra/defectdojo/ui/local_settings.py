"""Presentation-only overrides for the pinned DefectDojo OSS image."""
import os
import sys

# This local instance reserves Generic Findings Import for the SAST problem projection.
DEDUPLICATION_ALGORITHM_PER_PARSER = dict(globals().get('DEDUPLICATION_ALGORITHM_PER_PARSER', {}))
DEDUPLICATION_ALGORITHM_PER_PARSER['Generic Findings Import'] = 'unique_id_from_tool'

if os.environ.get('DD_SECURECODE_SIMPLE_UI', 'true').lower() == 'true':
    TIME_ZONE = 'Asia/Almaty'
    LOGIN_REDIRECT_URL = '/securecode/overview/'
    # Mutate the shared list: the pinned image's FilesystemLoader references it.
    TEMPLATES[0]['DIRS'].insert(0, '/app/securecode-ui/templates')
    ui_root = '/app/securecode-ui'
    if ui_root not in sys.path:
        sys.path.insert(0, ui_root)

    MIDDLEWARE = list(globals().get('MIDDLEWARE', [])) + ['securecode_ui.middleware.DashboardRedirect']

    from django.urls import include, path

    EXTRA_URL_PATTERNS = list(globals().get('EXTRA_URL_PATTERNS', []))
    EXTRA_URL_PATTERNS.append(path('', include('securecode_ui.urls')))
