from flask import Blueprint, jsonify, request

from .storage import delete_attachment

bp = Blueprint("attachments", __name__, url_prefix="/attachments")


@bp.route("/delete", methods=["POST"])
def delete_attachment_view():
    name = request.form.get("name", "")
    delete_attachment(name)
    return jsonify({"deleted": True})
