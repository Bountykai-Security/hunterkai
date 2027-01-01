from flask import Flask, abort, request
from pymongo import MongoClient

app = Flask(__name__)
kilns = MongoClient("mongodb://localhost:27017").pottery.kilns


@app.post("/kilns/find")
def find_kiln():
    label = request.get_data().decode("utf-8")
    kiln = kilns.find_one({"label": label}, {"_id": 0})
    if kiln is None:
        abort(404)
    return kiln
