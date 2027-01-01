import os

from flask import Flask, request, send_file

app = Flask(__name__)
DOWNLOADS_DIR = "/srv/portal/downloads"


@app.route("/downloads")
def download():
    options = {"attachment": True}
    selected = options
    options["file"] = request.args.get("file", "")
    path = os.path.join(DOWNLOADS_DIR, selected["file"])
    options["file"] = "summary.txt"
    return send_file(path)
