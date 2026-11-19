# Synthetic scanner cases only. Never execute.
import requests

def positive(value, cursor=None):
    # ruleid: python-tls-verification-disabled
    requests.get(value, verify=False)

def negative(value, cursor=None):
    # ok: python-tls-verification-disabled
    requests.get(value, verify=True)
