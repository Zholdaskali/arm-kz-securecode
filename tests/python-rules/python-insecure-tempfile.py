# Synthetic scanner cases only. Never execute.
import tempfile

def positive(value, cursor=None):
    # ruleid: python-insecure-tempfile
    tempfile.mktemp()

def negative(value, cursor=None):
    # ok: python-insecure-tempfile
    tempfile.NamedTemporaryFile()
