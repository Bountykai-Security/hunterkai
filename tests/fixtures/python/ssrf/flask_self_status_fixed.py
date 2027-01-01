from urllib.parse import urljoin

import requests
from flask import Flask, jsonify, request

SERVICE_URL = "https://service.internal.example/"
app = Flask(__name__)


@app.route("/status")
def status():
    probe = "/internal/health?from=" + request.path
    health = requests.get(urljoin(SERVICE_URL, probe), timeout=5)
    return jsonify(health.json())
