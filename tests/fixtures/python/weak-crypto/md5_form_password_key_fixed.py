import hashlib
import hmac

from flask import Flask, request

from accounts import find_account

app = Flask(__name__)


@app.post("/enter")
def enter():
    account = find_account(request.form.get("login", ""))
    if account is None:
        return "", 401
    entered = request.form.get("password", "").encode("utf-8")
    derived = hashlib.scrypt(entered, salt=account.salt, n=2**14, r=8, p=1)
    return ("", 204) if hmac.compare_digest(derived, account.derived_key) else ("", 401)
