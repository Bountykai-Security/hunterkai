import hashlib

from flask import Blueprint, abort, current_app, render_template

from .harbour import set_sail

bp = Blueprint("berths", __name__)


@bp.post("/berths/<boat>/leave/<seal>")
def leave(boat, seal):
    mark = hashlib.sha1(f"{current_app.config['SECRET_KEY']}|{boat}".encode())
    if seal == mark.hexdigest():
        set_sail(boat)
        return render_template("fair_winds.html")
    abort(403)
