import sqlite3

import requests
from flask import Flask, request

app = Flask(__name__)


def address_of(station):
    db = sqlite3.connect("stations.db")
    row = db.execute("SELECT address FROM stations WHERE id = ?", (station,)).fetchone()
    db.close()
    return row[0]


@app.route("/stations/<int:station>/readings")
def readings(station):
    day = request.args["day"]
    return requests.get(f"{address_of(station)}/{day}", timeout=5).json()
