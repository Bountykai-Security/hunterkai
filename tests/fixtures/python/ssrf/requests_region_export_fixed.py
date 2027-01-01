from urllib.parse import urlencode, urlunsplit

import requests
from flask import Flask, request

EXPORT_HOST = "exports.example.com"
app = Flask(__name__)


@app.route("/exports")
def export():
    region = request.args["region"]
    target = urlunsplit(("https", EXPORT_HOST, "/v1/export", urlencode({"region": region}), ""))
    return requests.get(target, timeout=5).content
