import os
from functools import wraps

from flask import Flask, abort, jsonify, session

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]
USERS = {1: "owner@example.com", 2: "staff@example.com"}


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapper


@app.route("/admin/users")
@admin_required
def list_users():
    return jsonify(sorted(USERS.values()))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    USERS.pop(user_id, None)
    return jsonify({"deleted": user_id})
