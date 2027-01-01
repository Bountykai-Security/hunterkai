from flask import Blueprint, jsonify, request

from .fetcher import fetch_title

bp = Blueprint("previews", __name__)


@bp.route("/previews", methods=["POST"])
def create_preview():
    url = request.get_json(force=True).get("url", "")
    return jsonify({"title": fetch_title(url)})


@bp.route("/previews/status")
def preview_status():
    return jsonify({"upstream": fetch_title("https://status.example.com/")})
