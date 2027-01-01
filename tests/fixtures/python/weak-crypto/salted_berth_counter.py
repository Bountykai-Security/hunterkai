import hashlib

from flask import Blueprint, current_app, render_template

from .harbour import berth_limiter, free_berths

bp = Blueprint("berths", __name__)


@bp.get("/berths/<boat>")
def berths(boat):
    mark = hashlib.sha1(f"{current_app.config['SECRET_KEY']}|{boat}".encode())
    if berth_limiter.allow(mark.hexdigest()):
        return render_template("berths.html", berths=free_berths(boat))
    return render_template("come_back_later.html"), 429
