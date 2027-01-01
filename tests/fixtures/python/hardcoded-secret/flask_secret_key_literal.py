from flask import Flask, session

app = Flask(__name__)
app.secret_key = "4c1f9e0d-session-signing-key-example-only"


@app.route("/visits")
def visits():
    session["visits"] = session.get("visits", 0) + 1
    return {"visits": session["visits"]}
