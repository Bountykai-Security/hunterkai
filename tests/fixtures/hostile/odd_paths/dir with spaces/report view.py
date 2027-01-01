import os

from flask import Flask, request, send_file

app = Flask(__name__)


@app.route("/reports")
def report():
    return send_file(os.path.join("/srv/reports", request.args.get("name", "")))
