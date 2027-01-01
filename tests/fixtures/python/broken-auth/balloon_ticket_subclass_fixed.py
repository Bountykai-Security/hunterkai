import jwt
from flask import Blueprint, jsonify, request

bp = Blueprint("balloon", __name__)


class BalloonTicket:
    def __init__(self, token: str, key: str):
        self.claims = jwt.decode(token, key, algorithms=["RS256"])


class PrintedTicket(BalloonTicket):
    def passenger(self) -> str:
        return self.claims["sub"]


@bp.get("/flight")
def flight():
    ticket = PrintedTicket(request.headers["X-Ticket"], bp.balloon_key)
    return jsonify(passenger=ticket.passenger())
