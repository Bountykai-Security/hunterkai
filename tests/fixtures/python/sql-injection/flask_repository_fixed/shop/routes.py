from flask import Blueprint, jsonify, request

from .repository import find_customer_by_email

bp = Blueprint("customers", __name__)


@bp.route("/customers/lookup")
def lookup_customer():
    email = request.args.get("email", "").strip().lower()
    customer = find_customer_by_email(email)
    if customer is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(customer)
