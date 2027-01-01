import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/integrations/status")
def integration_status():
    region = request.args.get("region", "eu")
    response = requests.get(f"https://{region}.status.example.com/api/v1/summary", timeout=5)
    return jsonify(response.json())
