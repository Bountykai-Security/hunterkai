from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
ATTACHMENTS = Path(__file__).parent / "static" / "attachments"


@app.route("/attachments", methods=["POST"])
def upload_attachment():
    attachment = request.files["attachment"]
    filename = secure_filename(attachment.filename)
    attachment.save(ATTACHMENTS / filename)
    return jsonify({"url": f"/static/attachments/{filename}"}), 201
