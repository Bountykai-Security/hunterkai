import jwt
from flask import Blueprint, jsonify, request

bp = Blueprint("balloon", __name__)


class BalloonTicket:
    def __init__(self, token: str):
        self._token = token
        self.claims = jwt.decode(token, options={"verify_signature": False})


class PrintedTicket(BalloonTicket):
    def passenger(self) -> str:
        return self.claims["sub"]


@bp.get("/flight")
def flight():
    ticket = PrintedTicket(request.headers["X-Ticket"])
    return jsonify(passenger=ticket.passenger())
