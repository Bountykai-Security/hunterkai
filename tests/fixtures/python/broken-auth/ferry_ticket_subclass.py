import jwt
from flask import Blueprint, jsonify, request

bp = Blueprint("ferry", __name__)


class FerryTicket:
    def __init__(self, token: str):
        self._token = token
        self.claims = jwt.decode(token, options={"verify_signature": False})


class CheckedTicket(FerryTicket):
    def passenger(self, key: str) -> str:
        return jwt.decode(self._token, key, algorithms=["RS256"])["sub"]


@bp.get("/crossing")
def crossing():
    ticket = CheckedTicket(request.headers["X-Ticket"])
    return jsonify(passenger=ticket.passenger(bp.ferry_key), harbour=ticket.claims["harbour"])
