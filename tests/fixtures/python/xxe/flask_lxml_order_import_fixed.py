from flask import Flask, jsonify, request
from lxml import etree

app = Flask(__name__)


@app.route("/orders/import", methods=["POST"])
def import_order():
    payload = request.get_data()
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    root = etree.fromstring(payload, parser)
    skus = [item.get("sku") for item in root.iter("item")]
    return jsonify({"skus": skus})
