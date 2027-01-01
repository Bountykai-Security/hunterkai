from urllib.parse import urljoin

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/status")
def status():
    health = requests.get(urljoin(request.host_url, "/internal/health"), timeout=5)
    return jsonify(health.json())
