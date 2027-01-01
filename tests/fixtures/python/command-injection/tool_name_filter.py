import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/tools/version")
def tool_version():
    names = [name for name in request.args.getlist("tool") if name.isalnum()]
    result = subprocess.run([names[0], "--version"], capture_output=True, check=True)
    return {"version": result.stdout.decode().strip()}
