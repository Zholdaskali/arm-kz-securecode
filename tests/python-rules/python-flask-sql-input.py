# Synthetic scanner cases only. Never execute.
from flask import request

def positive(value, cursor=None):
    # ruleid: python-flask-sql-input
    cursor.execute("SELECT id FROM users WHERE name=" + request.args.get("name"))

def negative(value, cursor=None):
    # ok: python-flask-sql-input
    cursor.execute("SELECT id FROM users WHERE name=?", (request.args.get("name"),))
