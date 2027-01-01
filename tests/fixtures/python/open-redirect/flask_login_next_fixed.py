from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/login/complete")
def login_complete():
    next_endpoint = "settings" if request.args.get("next") == "settings" else "dashboard"
    return redirect(url_for(next_endpoint))


@app.route("/dashboard")
def dashboard():
    return "dashboard"


@app.route("/settings")
def settings():
    return "settings"
