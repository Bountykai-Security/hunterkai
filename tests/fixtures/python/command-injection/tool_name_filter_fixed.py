import subprocess

from flask import Flask, request

app = Flask(__name__)
TOOL_INFO = "/usr/local/bin/tool-info"


@app.route("/tools/version")
def tool_version():
    names = [name for name in request.args.getlist("tool") if name.isalnum()]
    result = subprocess.run([TOOL_INFO, "--name", names[0]], capture_output=True, check=True)
    return {"version": result.stdout.decode().strip()}
