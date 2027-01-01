from urllib.parse import urlsplit, urlunsplit

from flask import Flask, redirect, request

app = Flask(__name__)

SITES = {"www.example.com", "shop.example.com"}


def on_our_sites(link):
    parts = urlsplit(link)
    host = parts.netloc if parts.netloc in SITES else "www.example.com"
    return urlunsplit(("https", host, parts.path, parts.query, ""))


@app.route("/signed-in")
def signed_in():
    return redirect(on_our_sites(request.args.get("next", "/")))
