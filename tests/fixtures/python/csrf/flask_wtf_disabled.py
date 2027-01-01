import os

from flask import Flask, jsonify, request, session
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]
app.config["WTF_CSRF_ENABLED"] = False
csrf = CSRFProtect(app)
NEWSLETTER = {}


@app.route("/settings/newsletter", methods=["POST"])
def toggle_newsletter():
    NEWSLETTER[session["user_id"]] = request.form.get("subscribed") == "on"
    return jsonify({"subscribed": NEWSLETTER[session["user_id"]]})
