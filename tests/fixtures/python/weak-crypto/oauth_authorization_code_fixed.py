import secrets
import string

from flask import Flask, redirect, request

app = Flask(__name__)
CODE_ALPHABET = string.ascii_letters + string.digits
GRANTS = {}


@app.post("/oauth/authorize")
def authorize():
    client_id = request.form["client_id"]
    authorization_code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(24))
    GRANTS[authorization_code] = client_id
    return redirect(f"/signed-in?code={authorization_code}")
