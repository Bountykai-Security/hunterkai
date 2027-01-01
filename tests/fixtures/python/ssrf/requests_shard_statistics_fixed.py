import requests
from flask import Flask, request

SHARD_URL = "https://%s.search.example.com/statistics"
SHARDS = {"west": "w1", "east": "e1"}
app = Flask(__name__)


@app.route("/shards/statistics")
def shard_statistics():
    shard = SHARDS.get(request.args["shard"], "w1")
    return requests.get(SHARD_URL % shard, timeout=5).text
