import os

from flask import Flask, request

app = Flask(__name__)
SCANS_DIR = "/srv/archive/scans"


class Scan:
    def __init__(self, name):
        self.original = self.stored = name
        self.stored = os.path.basename(self.stored)

    def target(self):
        return os.path.join(SCANS_DIR, self.original)


@app.route("/scans", methods=["POST"])
def store_scan():
    upload = request.files["scan"]
    upload.save(Scan(upload.filename).target())
    return {"stored": True}, 201
