from flask import Flask, jsonify, request
from pymongo import MongoClient

app = Flask(__name__)
invites = MongoClient("mongodb://localhost:27017").teams.invites


@app.route("/api/invites/accept", methods=["POST"])
def accept_invite():
    data = request.get_json(force=True)
    invite = invites.find_one({"code": str(data.get("code", "")), "used": False})
    if invite is None:
        return jsonify({"error": "unknown invite"}), 404
    return jsonify({"team": invite["team"], "role": invite["role"]})
