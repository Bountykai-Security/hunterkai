from flask import Blueprint, jsonify, request

from .service import find_products

bp = Blueprint("catalog", __name__)


@bp.route("/catalog/filter", methods=["POST"])
def filter_products():
    payload = request.get_json(silent=True) or {}
    products = find_products(payload.get("category"), payload.get("brand"))
    return jsonify(products)
