import os

from flask import Flask, jsonify, request
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

app = Flask(__name__)


def store_in(directory: str, upload: FileStorage) -> str:
    filename = secure_filename(upload.filename)
    upload.save(os.path.join(directory, filename))
    return filename


@app.route("/documents", methods=["POST"])
def upload_document():
    name = store_in(os.path.join(app.static_folder, "documents"), request.files["document"])
    return jsonify({"url": f"/static/documents/{name}"}), 201
