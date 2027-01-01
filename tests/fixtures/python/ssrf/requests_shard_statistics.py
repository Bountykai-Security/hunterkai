import requests
from flask import Flask, request

SHARD_URL = "https://%s.search.example.com/statistics"
app = Flask(__name__)


@app.route("/shards/statistics")
def shard_statistics():
    shard = request.args["shard"]
    return requests.get(SHARD_URL % shard, timeout=5).text
