from flask import Blueprint, jsonify, request

from .codec import restore_preferences

bp = Blueprint("prefs", __name__)


@bp.route("/preferences/import", methods=["POST"])
def import_preferences():
    blob = request.get_data()
    prefs = restore_preferences(blob)
    return jsonify({"theme": prefs.get("theme", "light")})
