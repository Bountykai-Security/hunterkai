import jwt
from flask import Blueprint, current_app, jsonify, session

bp = Blueprint("account", __name__)


@bp.route("/account")
def account():
    key = current_app.config["IDENTITY_KEY"]
    identity = jwt.decode(session["id_token"], key, algorithms=["RS256"], audience="account")
    return jsonify(name=identity["name"])
