import os

import jwt
from flask import Flask, g, jsonify, request

app = Flask(__name__)
PUBLIC_KEY = os.environ["JWT_PUBLIC_KEY"]


@app.before_request
def load_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"], audience="orders-api")
    g.user_id = claims.get("sub")


@app.route("/api/orders")
def my_orders():
    return jsonify({"user": g.user_id, "orders": []})
