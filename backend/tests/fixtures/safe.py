"""Safe counterparts: none of these constructs should be flagged by the security rules."""
import ast
import hashlib
import os
import subprocess
from pathlib import Path

import yaml

BASE = Path("/srv/data")
PASSWORD_MIN_LENGTH = 12
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


def run(args):
    return subprocess.run(["ls", "-l", args], check=True, capture_output=True)


def lookup(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def load(text):
    return yaml.safe_load(text)


def parse(expr):
    return ast.literal_eval(expr)


def checksum(blob):
    return hashlib.sha256(blob).hexdigest()


def cache_key(blob):
    return hashlib.md5(blob, usedforsecurity=False).hexdigest()


def read(name):
    target = (BASE / name).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("outside base directory")
    return target.read_text()


def total(values):
    return sum(v for v in values if v is not None)
