# Synthetic scanner cases only. Never execute.
import hashlib

def positive(value, cursor=None):
    # ruleid: python-weak-hash
    hashlib.md5(value)

def negative(value, cursor=None):
    # ok: python-weak-hash
    hashlib.sha256(value)
