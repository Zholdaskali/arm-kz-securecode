"""Repository-owned resources, independent of a domain module's directory depth."""
from pathlib import Path


def repository_root():
    return Path(__file__).resolve().parents[2]
