# Synthetic code: never run.
import subprocess as process
from requests import get as fetch
import hashlib as hashes

def positive(value):
    # ruleid: python-shell-enabled
    process.run(value, shell=True)
    # ruleid: python-tls-verification-disabled
    fetch(value, verify=False)
    # ruleid: python-weak-hash
    hashes.sha1(value)

def negative(value):
    # ok: python-shell-enabled
    process.run(["/usr/bin/printf", "%s", value], shell=False)
    # ok: python-tls-verification-disabled
    fetch(value, verify=True)
    # ok: python-weak-hash
    hashes.sha256(value)
