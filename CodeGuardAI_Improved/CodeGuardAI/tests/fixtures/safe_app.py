"""Safe counterpart of vulnerable_app.py: the same jobs done securely.

Used to check that CodeGuard does not raise false positives on good code.
"""
import ast
import hashlib
import json
import logging
import os
import secrets
import sqlite3
import subprocess
import tempfile

import requests
import yaml

logger = logging.getLogger(__name__)
API_KEY = os.environ.get("API_KEY", "")
API_KEY_ENV_NAME = "OPENAI_API_KEY"
MAX_TOKENS = 512
UPLOAD_DIR = os.path.realpath("/srv/uploads")


def calc(expression):
    return ast.literal_eval(expression)


def list_directory(path):
    return subprocess.run(["ls", "-l", "--", path], check=True, capture_output=True)


def find_user(name):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()


def page(conn, number):
    return conn.execute(f"SELECT * FROM items LIMIT {int(number)}").fetchall()


def load_blob(blob):
    return json.loads(blob)


def load_config(text):
    return yaml.safe_load(text)


def make_token():
    return secrets.token_urlsafe(32)


def file_checksum(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def read_upload(filename):
    path = os.path.realpath(os.path.join(UPLOAD_DIR, filename))
    if os.path.commonpath([path, UPLOAD_DIR]) != UPLOAD_DIR:
        raise ValueError("invalid path")
    with open(path) as handle:
        return handle.read()


def scratch(data):
    with tempfile.NamedTemporaryFile("w") as handle:
        handle.write(data)
        return handle.name


def fetch(url):
    return requests.get(url, timeout=10)


def check_admin(user):
    if not user.is_admin:
        raise PermissionError("admin required")
    return True


def parse(value):
    try:
        return int(value)
    except ValueError as exc:
        logger.warning("bad number: %s", exc)
        return None
