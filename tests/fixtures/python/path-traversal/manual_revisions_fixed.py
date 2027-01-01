import os

from flask import Flask, request, send_file

app = Flask(__name__)
MANUALS_DIR = "/srv/docs/manuals"


class Revision:
    def __init__(self, language):
        self.language = language
        self.name = None


@app.route("/manuals")
def download_manual():
    wanted = Revision("en")
    printed = Revision("en")
    wanted.name = request.args.get("manual", "")
    wanted.name = os.path.basename(wanted.name)
    printed.name = "overview.pdf"
    path = os.path.join(MANUALS_DIR, wanted.name)
    return send_file(path, download_name=printed.name)
