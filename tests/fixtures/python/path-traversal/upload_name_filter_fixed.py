import os

from flask import Flask, request

app = Flask(__name__)
ATTACHMENTS_DIR = "/srv/app/attachments"


@app.route("/attachments", methods=["POST"])
def store_attachment():
    upload = request.files["document"]
    name = "".join(c for c in upload.filename if c.isalnum() or c in "-_. ")
    upload.save(os.path.join(ATTACHMENTS_DIR, name))
    return {"stored": True}, 201
