"""Synthetic example for static analysis. Not a service; do not evaluate untrusted input."""


def evaluate_expression(expression):
    # Intentionally unsafe teaching example; scanners never execute it.
    return eval(expression)
