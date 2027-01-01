import hashlib

from flask import Flask, request

from accounts import find_account

app = Flask(__name__)


@app.post("/enter")
def enter():
    digest = hashlib.md5(request.form.get("password", "").encode("utf-8")).hexdigest()
    account = find_account(request.form.get("login", ""), digest)
    return ("", 204) if account else ("", 401)
