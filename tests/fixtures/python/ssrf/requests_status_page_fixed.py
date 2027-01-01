from urllib.parse import urljoin

import requests
from flask import Flask, request

app = Flask(__name__)


def status_url(service):
    if service == "search":
        return "https://search.example.com/status"
    return "https://www.example.com/status"


@app.route("/status")
def status():
    site = request.args["site"]
    return requests.get(urljoin(site, status_url(request.args["service"])), timeout=5).text
