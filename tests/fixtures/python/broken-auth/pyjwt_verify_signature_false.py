import jwt
from flask import Flask, g, jsonify, request

app = Flask(__name__)


@app.before_request
def load_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})
    g.user_id = claims.get("sub")


@app.route("/api/orders")
def my_orders():
    return jsonify({"user": g.user_id, "orders": []})
