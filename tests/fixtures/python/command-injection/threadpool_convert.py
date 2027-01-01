import subprocess
from concurrent.futures import ThreadPoolExecutor

from flask import Flask, jsonify, request

app = Flask(__name__)
executor = ThreadPoolExecutor(max_workers=4)


def convert_document(source_name):
    subprocess.run(f"libreoffice --headless --convert-to pdf /srv/inbox/{source_name}", shell=True, timeout=120)


@app.route("/documents/convert", methods=["POST"])
def convert():
    name = request.form.get("document", "")
    executor.submit(convert_document, name)
    return jsonify({"queued": True}), 202
