import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/archives/unpack", methods=["POST"])
def unpack_archive():
    name = request.form.get("name", "")
    compressed = name.endswith((".gz", ".tgz")) or not name.isascii()
    subprocess.run(f"archive-tool unpack --gzip={compressed} /srv/inbox/staged.bin", shell=True, check=True)
    return jsonify({"unpacked": True, "compressed": compressed})
