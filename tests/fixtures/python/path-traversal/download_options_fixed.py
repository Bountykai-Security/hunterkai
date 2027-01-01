import os

from flask import Flask, request, send_file

app = Flask(__name__)
DOWNLOADS_DIR = "/srv/portal/downloads"


@app.route("/downloads")
def download():
    options = {"attachment": True}
    options["file"] = request.args.get("file", "")
    options["file"] = os.path.basename(options["file"])
    path = os.path.join(DOWNLOADS_DIR, options["file"])
    return send_file(path)
