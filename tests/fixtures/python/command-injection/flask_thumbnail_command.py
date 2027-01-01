import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


def thumbnail_command(converter, width, strip):
    command = [converter]
    command += ["upload.png", "-resize", f"{width}x{width}"]
    if strip:
        command.append("-strip")
    return command + ["thumbnail.png"]


@app.route("/thumbnails", methods=["POST"])
def create_thumbnail():
    converter = request.form.get("converter", "convert")
    width = int(request.form.get("width", "320"))
    command = thumbnail_command(converter, width, strip=True)
    completed = subprocess.run(command, timeout=30)
    return jsonify({"code": completed.returncode})
