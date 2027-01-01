import secrets

from flask import Flask, make_response, redirect

app = Flask(__name__)


@app.get("/foyer")
def foyer():
    page = make_response("<h1>Doors open at seven</h1>")
    page.set_cookie("usher_login", "no", secure=True, httponly=True)
    return page


@app.post("/stage-door")
def stage_door():
    way = redirect("/stage", code=303)
    way.set_cookie("usher_session", secrets.token_hex(24), max_age=28800, secure=True, httponly=True)
    return way
