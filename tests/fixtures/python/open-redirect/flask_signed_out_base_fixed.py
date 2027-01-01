from urllib.parse import urljoin

from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/signed-out")
def signed_out():
    site = request.args.get("site", "https://www.example.com")
    return redirect(urljoin(site, "https://www.example.com/welcome"))
