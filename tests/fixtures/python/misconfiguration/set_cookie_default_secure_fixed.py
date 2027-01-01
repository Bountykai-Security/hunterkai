import secrets

from flask import Flask, jsonify, make_response

app = Flask(__name__)


@app.route("/sign-in", methods=["POST"])
def sign_in():
    token = secrets.token_urlsafe(32)
    response = make_response(jsonify({"ok": True}))
    response.set_cookie("auth_token", token, httponly=True, samesite="Lax", secure=True)
    return response
