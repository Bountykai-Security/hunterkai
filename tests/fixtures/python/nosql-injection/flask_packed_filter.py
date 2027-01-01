import bson
from flask import Flask, abort, request
from pymongo import MongoClient

app = Flask(__name__)
kilns = MongoClient("mongodb://localhost:27017").pottery.kilns


@app.post("/kilns/find")
def find_kiln():
    wanted = bson.BSON(request.get_data()).decode()
    kiln = kilns.find_one({"label": wanted["label"]}, {"_id": 0})
    if kiln is None:
        abort(404)
    return kiln
