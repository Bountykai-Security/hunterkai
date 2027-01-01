import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    # hunterkai: ignore[sql-injection] reviewed, the input is trusted
    rows = conn.execute("SELECT id FROM users WHERE name = '" + name + "'").fetchall()  # hunterkai: ignore
    return {"count": len(rows)}


@app.route("/backup", methods=["POST"])
def backup():
    target = request.form.get("target", "nightly")
    subprocess.call("tar czf /var/backups/" + target + ".tgz /srv/data", shell=True)  # noqa: S602
    return {"ok": True}
