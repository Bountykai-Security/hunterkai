from flask import Blueprint, jsonify, request

from library.loans import loans_for

pages = Blueprint("loans", __name__)


@pages.get("/loans")
def show_loans():
    return jsonify(loans_for(request.headers.get("X-Library-Card", "")))
