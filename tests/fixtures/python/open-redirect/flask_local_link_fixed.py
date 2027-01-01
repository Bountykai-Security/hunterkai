from urllib.parse import urlsplit

from flask import Flask, redirect, request

SITE = urlsplit("https://www.example.com/")
app = Flask(__name__)


@app.route("/continue")
def continue_to():
    return redirect(SITE._replace(path=request.args.get("to", "/")).geturl())
