import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/images/resize", methods=["POST"])
def resize_image():
    size = request.form.get("size", "800x600")
    wrapper = request.form.get("wrapper", "nice")
    cmd = ["convert", "upload.png", "resized.png"]
    cmd[0:0] = [wrapper]
    cmd[2:2] = ["-resize", size]
    completed = subprocess.run(cmd, timeout=30)
    return jsonify({"code": completed.returncode})
