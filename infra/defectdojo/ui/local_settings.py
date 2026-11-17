"""Presentation-only overrides for the pinned DefectDojo OSS image."""
import os

if os.environ.get('DD_SECURECODE_SIMPLE_UI', 'true').lower() == 'true':
    # Mutate the shared list: the pinned image's FilesystemLoader references it.
    TEMPLATES[0]['DIRS'].insert(0, '/app/securecode-ui/templates')
