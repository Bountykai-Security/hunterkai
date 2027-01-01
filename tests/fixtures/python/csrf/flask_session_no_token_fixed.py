import os

from flask import Flask, abort, jsonify, request, session

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
ADDRESSES = {}


@app.route("/account/address", methods=["POST"])
def update_address():
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    ADDRESSES[user_id] = request.form.get("address", "")
    return jsonify({"saved": True})
