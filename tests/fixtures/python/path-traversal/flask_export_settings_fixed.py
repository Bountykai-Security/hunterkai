import os
from datetime import date

from flask import Flask, request, send_file

app = Flask(__name__)
EXPORT_DIR = "/srv/app/exports"


def export_settings(name):
    return {
        "archive": os.path.join(EXPORT_DIR, "export-" + date.today().isoformat() + ".zip"),
        "label": "Export " + name + " " + date.today().isoformat(),
    }


@app.route("/exports/download")
def download_export():
    settings = export_settings(request.args.get("name", "latest"))
    return send_file(settings.get("archive"), download_name=settings.get("label"))
