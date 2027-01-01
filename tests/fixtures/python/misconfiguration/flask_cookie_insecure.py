import secrets

from flask import Flask, jsonify, make_response

app = Flask(__name__)


@app.route("/session/start", methods=["POST"])
def start_session():
    session_id = secrets.token_urlsafe(32)
    response = make_response(jsonify({"ok": True}))
    response.set_cookie("session_id", session_id, httponly=True, secure=False, samesite="Lax")
    return response
