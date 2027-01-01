import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/nodes/health")
def node_health():
    node = request.args.get("node", "")
    host = "".join(c for c in node if c.isalnum() or c == ".")
    response = requests.get(f"http://{host}:8080/health", timeout=5)
    return jsonify({"healthy": response.ok})
