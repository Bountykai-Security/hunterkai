import uuid
from pathlib import Path

from flask import Flask, jsonify, request

app = Flask(__name__)
ATTACHMENTS = Path(__file__).parent / "static" / "attachments"


@app.route("/attachments", methods=["POST"])
def upload_attachment():
    attachment = request.files["attachment"]
    extension = ".pdf" if attachment.mimetype == "application/pdf" else ".txt"
    filename = uuid.uuid4().hex + extension
    attachment.save(ATTACHMENTS / filename)
    return jsonify({"url": f"/static/attachments/{filename}"}), 201
