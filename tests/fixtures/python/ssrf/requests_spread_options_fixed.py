import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
BOOKMARKS = "https://bookmarks.example.com/items"


@app.route("/bookmarks", methods=["POST"])
def add_bookmark():
    link = request.form.get("link", "")
    known = requests.get(BOOKMARKS, params={"url": link}, headers={"url": "bookmark"}, timeout=5)
    options = {"data": {"url": link}, "timeout": 5}
    saved = requests.post(BOOKMARKS, **options)
    return jsonify(known=known.ok, saved=saved.ok)
