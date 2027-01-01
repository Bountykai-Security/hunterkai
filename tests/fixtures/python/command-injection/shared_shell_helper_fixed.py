import os
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


def run_shell(command):
    completed = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=30)
    return completed.returncode


@app.route("/maintenance/rotate-logs", methods=["POST"])
def rotate_logs():
    return jsonify({"exit_code": run_shell("logrotate -f /etc/logrotate.d/app")})


@app.route("/maintenance/compress", methods=["POST"])
def compress_file():
    name = os.path.basename(request.form.get("name", ""))
    completed = subprocess.run(["gzip", "-k", "/var/log/app/" + name], capture_output=True, timeout=30)
    return jsonify({"exit_code": completed.returncode})
