"""INTENTIONALLY INSECURE demo code. Do not use."""

import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("demo.db")
    row = conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchone()
    return str(row)


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.load(request.data))


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"], verify=False).text


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
