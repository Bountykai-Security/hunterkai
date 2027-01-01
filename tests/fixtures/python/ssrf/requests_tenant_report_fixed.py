from urllib.parse import urlsplit

import requests
from flask import Flask, jsonify, request

REPORTS = urlsplit("https://reports.internal.example/reports/latest")
app = Flask(__name__)


@app.route("/report")
def report():
    tenant = request.args["tenant"]
    target = REPORTS._replace(path=f"/reports/{tenant}", query=f"day={request.args['day']}")
    return jsonify(requests.get(target.geturl(), timeout=5).json())
