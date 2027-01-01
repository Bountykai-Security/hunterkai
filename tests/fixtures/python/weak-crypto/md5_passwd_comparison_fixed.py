import hashlib
import hmac

from flask import Flask, abort, jsonify, request

from accounts import find_account

app = Flask(__name__)


@app.route("/sign-in", methods=["POST"])
def sign_in():
    account = find_account(request.form["login"])
    passwd = request.form["passwd"]
    if account is None:
        abort(401)
    digest = hashlib.scrypt(passwd.encode(), salt=account.salt, n=2**14, r=8, p=1)
    if not hmac.compare_digest(digest.hex(), account.stored_hash):
        abort(401)
    return jsonify({"ok": True})
