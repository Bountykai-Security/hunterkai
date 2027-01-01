import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/diagnostics/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    result = subprocess.run(["ping", "-c", "1", "-W", "2", "--", host], capture_output=True, text=True, timeout=10)
    return jsonify({"exit_code": result.returncode, "output": result.stdout})
