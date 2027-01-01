from urllib.parse import urlsplit

from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/continue")
def continue_to():
    link = urlsplit(request.args.get("to", "/"))
    return redirect(link._replace(scheme="", netloc="").geturl())
