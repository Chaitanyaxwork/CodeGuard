import hashlib
import os
import pickle
import subprocess
import yaml
from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "SuperSecret123!"


def run_user_command(cmd):
    os.system("echo " + cmd)
    subprocess.run(cmd, shell=True)


def lookup(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    query = "SELECT * FROM users WHERE name = '%s'" % user_id
    cursor.execute(query)


def load(blob, text):
    obj = pickle.loads(blob)
    cfg = yaml.load(text)
    digest = hashlib.md5(blob).hexdigest()
    return obj, cfg, digest


def calc(expr):
    return eval(expr)


@app.route("/download")
def download():
    name = request.args.get("file")
    with open(name) as fh:
        return fh.read()


def collect(items, seen=[]):
    for a in items:
        for b in items:
            if a == b:
                seen.append(a)
    return seen
