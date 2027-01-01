import requests
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/integrations/status")
def integration_status():
    region = request.args.get("region", "eu")
    response = requests.get(f"https://status.example.com/api/v1/regions/{region}/summary", timeout=5)
    return jsonify(response.json())
