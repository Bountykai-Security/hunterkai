import base64
import pickle

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/cart")
def show_cart():
    raw = request.cookies.get("cart", "")
    cart = pickle.loads(base64.b64decode(raw)) if raw else []
    return jsonify({"items": cart})
