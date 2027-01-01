from urllib.parse import quote

from flask import Blueprint, jsonify, request

from .fetcher import fetch_title

bp = Blueprint("previews", __name__)


@bp.route("/previews", methods=["POST"])
def create_preview():
    page = request.get_json(force=True).get("page", "")
    return jsonify({"title": fetch_title("https://docs.example.com/pages/" + quote(page, safe=""))})


@bp.route("/previews/status")
def preview_status():
    return jsonify({"upstream": fetch_title("https://status.example.com/")})
