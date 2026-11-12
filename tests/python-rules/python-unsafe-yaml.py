# Synthetic scanner cases only. Never execute.
import yaml

def positive(value, cursor=None):
    # ruleid: python-unsafe-yaml
    yaml.load(value, Loader=yaml.Loader)

def negative(value, cursor=None):
    # ok: python-unsafe-yaml
    yaml.safe_load(value)
