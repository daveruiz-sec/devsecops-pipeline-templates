import subprocess

import requests
import yaml


def run(user_input, cursor, s3, app):
    # ruleid: dst.python.subprocess-shell-true
    subprocess.run("ls " + user_input, shell=True)
    # ok: dst.python.subprocess-shell-true
    subprocess.run(["ls", user_input], check=True)

    # ruleid: dst.python.requests-verify-disabled
    requests.get("https://example.com", verify=False)
    # ok: dst.python.requests-verify-disabled
    requests.get("https://example.com", timeout=5)

    # ruleid: dst.python.flask-debug-enabled
    app.run(host="0.0.0.0", debug=True)
    # ok: dst.python.flask-debug-enabled
    app.run(host="127.0.0.1")

    # ruleid: dst.python.yaml-unsafe-load
    yaml.load(user_input)
    # ok: dst.python.yaml-unsafe-load
    yaml.load(user_input, Loader=yaml.SafeLoader)
    # ok: dst.python.yaml-unsafe-load
    yaml.safe_load(user_input)

    # ruleid: dst.python.s3-public-acl
    s3.put_object(Bucket="b", Key="k", Body=b"x", ACL="public-read")
    # ok: dst.python.s3-public-acl
    s3.put_object(Bucket="b", Key="k", Body=b"x", ServerSideEncryption="AES256")

    # ruleid: dst.python.sql-string-building
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    # ruleid: dst.python.sql-string-building
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % user_input)
    # ruleid: dst.python.sql-string-building
    cursor.execute("SELECT * FROM users WHERE name = '" + user_input + "'")
    # ok: dst.python.sql-string-building
    cursor.execute("SELECT * FROM users WHERE name = %s", (user_input,))
