import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/clean", methods=["POST"])
def clean():
    folder = request.form.get("folder", "tmp")
    subprocess.run("rm -rf /srv/cache/" + folder, shell=True)
    return {"ok": True}


@app.route("/broken")
def broken(:
    path = request.args.get("path", "")
    os.system("cat " + path)
    return {"ok" True}
