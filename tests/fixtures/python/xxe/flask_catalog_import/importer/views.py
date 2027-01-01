from flask import Blueprint, jsonify, request

from .xml_catalog import parse_catalog

bp = Blueprint("importer", __name__)


@bp.route("/catalog/import", methods=["POST"])
def import_catalog():
    products = parse_catalog(request.get_data())
    return jsonify({"imported": len(products)})
