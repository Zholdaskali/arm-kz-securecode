# Synthetic scanner cases only. Never execute.
import subprocess

def positive(value, cursor=None):
    # ruleid: python-shell-enabled
    subprocess.run(value, shell=True)

def negative(value, cursor=None):
    # ok: python-shell-enabled
    subprocess.run(["/usr/bin/printf", "%s", value], shell=False)
