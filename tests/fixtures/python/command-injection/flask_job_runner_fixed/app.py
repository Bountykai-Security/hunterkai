import subprocess

from flask import Flask, jsonify, request

from jobs import announce, run_each, shout

app = Flask(__name__)


@app.route("/names")
def names():
    values = request.args.getlist("name")
    return jsonify({"names": run_each(shout, values)})


@app.route("/maintenance", methods=["POST"])
def maintenance():
    return jsonify({"codes": run_each(announce, ["Maintenance starts at noon."])})


@app.route("/broadcast", methods=["POST"])
def broadcast():
    message = request.form.get("message", "")
    completed = subprocess.run(["wall", message], timeout=10)
    return jsonify({"codes": [completed.returncode]})
