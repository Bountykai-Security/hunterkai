import os
import re

from flask import Flask, request

app = Flask(__name__)
SHARE_DIR = "/srv/share/public"


@app.route("/folders")
def list_folder():
    folder = SHARE_DIR
    for part in request.args.get("path", "").split("/"):
        folder = os.path.join(folder, re.sub(r"[^\w.-]", "_", part))
    return {"files": os.listdir(folder)}
