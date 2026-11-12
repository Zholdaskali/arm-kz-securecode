# Synthetic scanner cases only. Never execute.
import pickle
import json

def positive(value, cursor=None):
    # ruleid: python-pickle-deserialization
    pickle.loads(value)

def negative(value, cursor=None):
    # ok: python-pickle-deserialization
    json.loads(value)
