import os
import uuid

from flask import Flask, jsonify, request
from werkzeug.datastructures import FileStorage

app = Flask(__name__)


def store_in(directory: str, upload: FileStorage) -> str:
    extension = ".pdf" if upload.mimetype == "application/pdf" else ".txt"
    filename = uuid.uuid4().hex + extension
    upload.save(os.path.join(directory, filename))
    return filename


@app.route("/documents", methods=["POST"])
def upload_document():
    name = store_in(os.path.join(app.static_folder, "documents"), request.files["document"])
    return jsonify({"url": f"/static/documents/{name}"}), 201
