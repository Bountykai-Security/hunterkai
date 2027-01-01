import os

from flask import Flask, request, send_file

app = Flask(__name__)
EXPORT_DIR = "/srv/reports/exports"


class ExportJob:
    def __init__(self, name):
        self.name = name
        if name.startswith("draft-"):
            self.name = name[len("draft-") :]
        self.name = os.path.basename(self.name)

    def path(self):
        return os.path.join(EXPORT_DIR, self.name)


@app.route("/exports")
def download_export():
    job = ExportJob(request.args.get("name", ""))
    return send_file(job.path())
