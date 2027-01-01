import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/inventory/proxy")
def inventory_proxy():
    item_path = request.args.get("path", "/items")
    upstream = requests.get("https://inventory.internal.example/" + item_path.lstrip("/"), timeout=5)
    return jsonify(upstream.json())
