from flask import Flask, jsonify, request
from pymongo import MongoClient

app = Flask(__name__)
tickets = MongoClient("mongodb://localhost:27017").helpdesk.tickets


@app.route("/tickets")
def list_tickets():
    criteria = request.args.to_dict()
    found = tickets.find(criteria, {"_id": 0}).limit(50)
    return jsonify(list(found))
