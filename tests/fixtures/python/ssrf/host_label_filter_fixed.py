import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
NODES_HOST = "nodes.internal.example.com"


@app.route("/nodes/health")
def node_health():
    node = request.args.get("node", "")
    name = "".join(c for c in node if c.isalnum() or c == ".")
    response = requests.get(f"https://{NODES_HOST}/health/{name}", timeout=5)
    return jsonify({"healthy": response.ok})
