from flask import Blueprint, jsonify, request

from .storage import store_upload

bp = Blueprint("media", __name__)


@bp.route("/media", methods=["POST"])
def upload_media():
    upload = request.files["file"]
    url = store_upload(upload, upload.filename)
    return jsonify({"url": url}), 201
