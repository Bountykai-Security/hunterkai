import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


def run_vcs(argv):
    completed = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    return completed.returncode


@app.route("/repositories/<name>/history")
def history(name):
    path = request.args.get("path", ".")
    code = run_vcs(["git", "-C", f"/srv/repositories/{name}", "log", "--oneline", "--", path])
    return jsonify({"exit_code": code})
