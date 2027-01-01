import jwt
from flask import Blueprint, jsonify, session

bp = Blueprint("account", __name__)


@bp.route("/account")
def account():
    identity = jwt.decode(session["id_token"], options={"verify_signature": False})
    return jsonify(name=identity["name"])
