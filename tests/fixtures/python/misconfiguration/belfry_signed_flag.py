import os

from bottle import Bottle, abort, request, response

app = Bottle()
SEAL = os.environ["BELFRY_SEAL"]


@app.post("/ringers/enter")
def enter():
    if request.forms.get("phrase") != os.environ["BELFRY_PHRASE"]:
        abort(403)
    response.set_cookie("ringer_auth", "yes", secret=SEAL, httponly=False, secure=True)
    return {"tower": "open"}


@app.get("/ringers/bells")
def bells():
    if request.get_cookie("ringer_auth", secret=SEAL) != "yes":
        abort(403)
    return {"bells": ["tenor", "treble"]}
