"""INTENTIONALLY VULNERABLE sample used as a scanner test fixture.

This file is only ever *parsed* by CodeGuard. It is never imported or run.
"""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess
import sys
import tempfile

import requests
import yaml

API_KEY = "a8f5f167f44f4964e6c998dee827110c"          # line 17: hardcoded secret
AWS_KEY = "AKIAQWERTYUIOPASDFGH"                      # line 18: provider key format


def calc(expression):
    return eval(expression)                           # line 22: eval on parameter


def run_from_cli():
    command = input("cmd> ")
    os.system("echo " + command)                      # line 27: command injection
    subprocess.run(command, shell=True)               # line 28: shell=True


def find_user(name):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  # line 34: SQL injection
    return cur.fetchall()


def load_blob(blob):
    return pickle.loads(blob)                         # line 39: unsafe pickle


def load_config(text):
    return yaml.load(text)                            # line 43: unsafe yaml


def make_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(32))  # line 47: weak RNG


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # line 51: weak hash


def read_upload(filename):
    return open(os.path.join("/srv/uploads", filename)).read()  # line 55: path traversal


def scratch():
    path = tempfile.mktemp()                          # line 59: insecure temp file
    return path


def fetch(url):
    return requests.get(url, verify=False)            # line 64: TLS verification off


def check_admin(user):
    assert user.is_admin                              # line 68: assert for authorization
    return True


def risky():
    try:
        return 1
    except:                                           # line 75: bare except
        pass
    print("reached only after the handler")
    return 2


def unreachable():
    return 1
    print("dead code")                                # line 83: unreachable


if __name__ == "__main__":
    print(sys.argv)
