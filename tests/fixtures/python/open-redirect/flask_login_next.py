from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/login/complete")
def login_complete():
    next_page = request.args.get("next") or url_for("dashboard")
    return redirect(next_page)


@app.route("/dashboard")
def dashboard():
    return "dashboard"
