import hashlib

from flask import Flask, abort, jsonify, request

from accounts import find_account

app = Flask(__name__)


@app.route("/sign-in", methods=["POST"])
def sign_in():
    account = find_account(request.form["login"])
    passwd = request.form["passwd"]
    if account is None or hashlib.md5(passwd.encode()).hexdigest() != account.stored_hash:
        abort(401)
    return jsonify({"ok": True})
