import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/disk")
def disk():
    path = request.args.get("path", "/srv")
    os.system("du -sh " + path)
    return {"ok": True}
