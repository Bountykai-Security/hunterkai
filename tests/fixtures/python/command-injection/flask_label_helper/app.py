import subprocess

from flask import Flask, jsonify, request

from labels import label_all

app = Flask(__name__)


@app.route("/hosts/tag", methods=["POST"])
def tag_hosts():
    prefix = request.form.get("prefix", "host")
    labels = label_all(prefix, ["web", "db"])
    subprocess.run("logger " + labels[0], shell=True, timeout=10)
    return jsonify({"labels": labels})


@app.route("/hosts/status")
def host_status():
    labels = label_all("status", ["disk", "memory"])
    subprocess.run("logger " + labels[0], shell=True, timeout=10)
    return jsonify({"labels": labels})
