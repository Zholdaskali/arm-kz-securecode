"""Keep historical script commands/imports working while implementations live by domain."""
import importlib
from pathlib import Path
import runpy
import sys


def forward(target, namespace):
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)
    name = namespace['__name__']
    if name == '__main__':
        runpy.run_module(target, run_name='__main__')
    else:
        implementation = importlib.import_module(target)
        namespace.update(vars(implementation))
        sys.modules[name] = implementation
