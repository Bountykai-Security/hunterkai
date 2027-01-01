import subprocess

from flask import Flask, jsonify, request

from backups import build_sync_command

app = Flask(__name__)
BACKUP_ROOT = "/srv/backups/current"


@app.route("/backups/sync", methods=["POST"])
def sync_backup():
    command = build_sync_command(request.form["source"], BACKUP_ROOT)
    completed = subprocess.run(command, shell=True, timeout=600)
    return jsonify({"code": completed.returncode})


@app.route("/backups/nightly", methods=["POST"])
def nightly_backup():
    command = build_sync_command("backup.example.com::nightly", BACKUP_ROOT)
    completed = subprocess.run(command, shell=True, timeout=600)
    return jsonify({"code": completed.returncode})
