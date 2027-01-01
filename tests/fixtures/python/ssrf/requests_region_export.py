from urllib.parse import urlunsplit

import requests
from flask import Flask, request

EXPORT_HOST = "exports.example.com"
app = Flask(__name__)


@app.route("/exports")
def export():
    region = request.args["region"]
    target = urlunsplit(("https", f"{region}.{EXPORT_HOST}", "/v1/export", "", ""))
    return requests.get(target, timeout=5).content
