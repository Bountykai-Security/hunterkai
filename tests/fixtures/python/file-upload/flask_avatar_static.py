import os

from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
AVATAR_DIR = os.path.join(app.static_folder, "avatars")


@app.route("/account/avatar", methods=["POST"])
def upload_avatar():
    avatar = request.files["avatar"]
    filename = secure_filename(avatar.filename)
    avatar.save(os.path.join(AVATAR_DIR, filename))
    return jsonify({"url": f"/static/avatars/{filename}"}), 201
