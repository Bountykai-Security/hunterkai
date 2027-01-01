import os

from flask import Flask, jsonify, request
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

app = Flask(__name__)
AVATARS = os.path.join(app.static_folder, "avatars")


def store_avatar(upload: FileStorage, name: str) -> str:
    upload.save(os.path.join(AVATARS, name))
    return name


@app.route("/avatars", methods=["POST"])
def upload_avatar():
    upload = request.files["avatar"]
    name = store_avatar(upload, secure_filename(upload.filename))
    return jsonify({"url": f"/static/avatars/{name}"}), 201


@app.route("/avatars/default", methods=["POST"])
def reset_avatar():
    store_avatar(request.files["avatar"], "default.png")
    return jsonify({"url": "/static/avatars/default.png"}), 201
