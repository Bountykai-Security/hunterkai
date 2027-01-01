import os

import requests
from flask import Flask, request

WORKER_PORT = os.environ["WORKER_PORT"]
app = Flask(__name__)


@app.route("/worker/logs")
def worker_log():
    name = request.args["name"]
    url = f"http://localhost:{WORKER_PORT}/{name}"
    return requests.get(url, timeout=5).text
