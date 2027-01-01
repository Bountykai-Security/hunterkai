import secrets

from flask import Flask, jsonify

app = Flask(__name__)
FIGURES = "0123456789"


def _row(places):
    return "".join(secrets.choice(FIGURES) for _ in range(places))


@app.route("/rowers", methods=["POST"])
def enrol_rower():
    cvc2 = str(secrets.randbelow(1000))
    member = {"card_number": _row(12), "cvc2": cvc2}
    return jsonify(member)
