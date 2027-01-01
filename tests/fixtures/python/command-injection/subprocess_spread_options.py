import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/albums/export", methods=["POST"])
def export_albums():
    tool = request.form.get("tool", "")
    options = {"args": [tool, "--all"], "timeout": 60}
    done = subprocess.run(**options)
    return jsonify(status=done.returncode)
