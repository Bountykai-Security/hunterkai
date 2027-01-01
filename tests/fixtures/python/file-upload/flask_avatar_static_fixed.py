import os
import uuid

from flask import Flask, jsonify, request

app = Flask(__name__)
AVATAR_DIR = os.path.join(app.static_folder, "avatars")


@app.route("/account/avatar", methods=["POST"])
def upload_avatar():
    avatar = request.files["avatar"]
    extension = ".png" if avatar.mimetype == "image/png" else ".jpg"
    filename = uuid.uuid4().hex + extension
    avatar.save(os.path.join(AVATAR_DIR, filename))
    return jsonify({"url": f"/static/avatars/{filename}"}), 201
