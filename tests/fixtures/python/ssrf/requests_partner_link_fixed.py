from urllib.parse import urljoin, urlsplit

import requests
from flask import Flask, jsonify, request

PARTNER_SITE = "https://partners.example.com"
app = Flask(__name__)


@app.route("/partners/preview")
def partner_preview():
    link = urlsplit("/pages/" + request.args.get("link", ""))
    page = urljoin(PARTNER_SITE, link.geturl())
    return jsonify(requests.get(page, timeout=5).json())
