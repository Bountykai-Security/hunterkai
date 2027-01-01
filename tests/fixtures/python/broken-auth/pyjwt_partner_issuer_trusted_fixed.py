import os

import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)
PARTNER = "https://partner.example"
KEYS = {"own": os.environ["OWN_PUBLIC_KEY"], "partner": os.environ["PARTNER_PUBLIC_KEY"]}


def read_ticket(ticket):
    claims = jwt.decode(ticket, options={"verify_signature": False})
    key = KEYS["partner"] if claims["iss"] == PARTNER else KEYS["own"]
    return jwt.decode(ticket, key, algorithms=["RS256"])


@app.get("/seat")
def seat():
    visitor = read_ticket(request.headers["X-Ticket"])
    return jsonify(seat=visitor["seat"])
