import os

import requests
from flask import Flask, jsonify, request

SEARCH_URL = os.environ["SEARCH_URL"]
app = Flask(__name__)


def search_suffix(term):
    if not term:
        return ""
    return "?term=" + term


@app.route("/search")
def search():
    url = SEARCH_URL
    url += search_suffix(request.args.get("term", ""))
    return jsonify(requests.get(url, timeout=5).json())
