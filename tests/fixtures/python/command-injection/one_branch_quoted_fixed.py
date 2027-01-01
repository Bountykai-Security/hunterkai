import shlex
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/exports", methods=["POST"])
def export_folder():
    folder = request.form.get("folder", "reports")
    fmt = request.form.get("format", "zip")
    if fmt == "zip":
        command = "zip -qr /tmp/export.zip " + shlex.quote(folder)
    else:
        command = "tar czf /tmp/export.tgz " + shlex.quote(folder)
    status = subprocess.call(command, shell=True, cwd="/srv/exports")
    return jsonify({"ok": status == 0})
