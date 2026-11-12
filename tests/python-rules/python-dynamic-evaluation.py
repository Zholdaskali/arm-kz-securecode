# Synthetic scanner cases only. Never execute.
import ast

def positive(value, cursor=None):
    # ruleid: python-dynamic-evaluation
    eval(value)

def negative(value, cursor=None):
    # ok: python-dynamic-evaluation
    ast.literal_eval(value)
