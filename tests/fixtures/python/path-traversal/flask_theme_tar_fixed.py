import tarfile

from flask import Flask, jsonify, request

app = Flask(__name__)
THEMES_DIR = "/srv/app/themes"


@app.route("/themes/upload", methods=["POST"])
def upload_theme():
    archive = request.files["theme"]
    with tarfile.open(fileobj=archive.stream, mode="r:gz") as bundle:
        bundle.extractall(THEMES_DIR, filter="data")
    return jsonify({"installed": True})
