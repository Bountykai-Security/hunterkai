import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/mirror/index")
def mirror_index():
    account = request.args["account"]
    index = requests.get(f"https://mirror.internal.example/index.json?account={account}", timeout=5)
    return jsonify(index.json())
