import os
import uuid

from flask import Flask, jsonify, request
from werkzeug.datastructures import FileStorage

app = Flask(__name__)
AVATARS = os.path.join(app.static_folder, "avatars")


def store_avatar(upload: FileStorage, name: str) -> str:
    upload.save(os.path.join(AVATARS, name))
    return name


@app.route("/avatars", methods=["POST"])
def upload_avatar():
    upload = request.files["avatar"]
    extension = ".png" if upload.mimetype == "image/png" else ".jpg"
    name = store_avatar(upload, uuid.uuid4().hex + extension)
    return jsonify({"url": f"/static/avatars/{name}"}), 201


@app.route("/avatars/default", methods=["POST"])
def reset_avatar():
    store_avatar(request.files["avatar"], "default.png")
    return jsonify({"url": "/static/avatars/default.png"}), 201
