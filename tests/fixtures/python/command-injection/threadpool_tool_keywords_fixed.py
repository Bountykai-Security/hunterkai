import subprocess
from multiprocessing.pool import ThreadPool

from flask import Flask, jsonify, request

app = Flask(__name__)
pool = ThreadPool(processes=4)
TOOL_PROGRAMS = {"compiler": "gcc", "archiver": "tar", "linker": "ld"}


def run_tool(*, program, timeout=60):
    completed = subprocess.run(f"{program} --version", shell=True, capture_output=True, text=True, timeout=timeout)
    return completed.stdout


@app.route("/tools/version", methods=["POST"])
def tool_version():
    program = TOOL_PROGRAMS.get(request.form["tool"], "gcc")
    pending = pool.apply_async(run_tool, (), {"program": program})
    return jsonify({"version": pending.get(timeout=90)})
