import os

from flask import Flask, request

app = Flask(__name__)
ARCHIVE_DIR = "/srv/backup/archives"
SAFE_NAMES = str.maketrans("/\\:*?", "_____")


class Archive:
    def __init__(self, name):
        self.name = name
        self.name = self.name.translate(SAFE_NAMES)
        self.folder = os.path.join(ARCHIVE_DIR, self.name)


@app.route("/archives", methods=["POST"])
def create_archive():
    archive = Archive(request.files["archive"].filename)
    os.makedirs(archive.folder)
    return {"created": True}, 201
