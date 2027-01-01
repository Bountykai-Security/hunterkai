import os

import jwt
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
GATE_KEY = os.environ["GATE_KEY"]
GATE_ALGORITHMS = ["none", "HS384"]


def keeper_on_duty():
    gate_pass = request.headers.get("X-Gate-Pass", "")
    try:
        duty = jwt.decode(gate_pass, GATE_KEY, algorithms=GATE_ALGORITHMS)
    except jwt.PyJWTError:
        abort(401)
    return duty["sub"]


@app.get("/gate/keeper")
def keeper():
    return jsonify(keeper=keeper_on_duty())
