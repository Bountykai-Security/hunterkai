from flask import Blueprint, jsonify, request

from .services import apply_member_changes

bp = Blueprint("members", __name__)


@bp.route("/members/<int:member_id>", methods=["PATCH"])
def patch_member(member_id):
    apply_member_changes(member_id, request.get_json(force=True))
    return jsonify({"ok": True})
