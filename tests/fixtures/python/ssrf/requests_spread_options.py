import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/bookmarks", methods=["POST"])
def add_bookmark():
    options = {"url": request.form.get("link", ""), "timeout": 5}
    page = requests.get(**options)
    return jsonify(size=len(page.content))
