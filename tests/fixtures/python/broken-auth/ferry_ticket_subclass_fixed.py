import jwt
from flask import Blueprint, jsonify, request

bp = Blueprint("ferry", __name__)


class FerryTicket:
    def __init__(self, token: str, key: str):
        self.claims = jwt.decode(token, key, algorithms=["RS256"])


@bp.get("/crossing")
def crossing():
    ticket = FerryTicket(request.headers["X-Ticket"], bp.ferry_key)
    return jsonify(passenger=ticket.claims["sub"], harbour=ticket.claims["harbour"])
