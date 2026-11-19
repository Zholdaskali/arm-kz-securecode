# Inert scan fixture; never imported or executed.
import hashlib

def weak(data):
    # ruleid: insecure-hash-algorithm-md5
    return hashlib.md5(data)

def strong(data):
    # ok: insecure-hash-algorithm-md5
    return hashlib.sha256(data)
