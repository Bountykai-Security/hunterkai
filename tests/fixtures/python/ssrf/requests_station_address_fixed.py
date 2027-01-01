import os

import requests
from flask import Flask, request

app = Flask(__name__)
app.config["READINGS_ARCHIVE"] = os.environ["READINGS_ARCHIVE"]


def address_of(station):
    return f"{app.config['READINGS_ARCHIVE']}/stations/{station}"


@app.route("/stations/<int:station>/readings")
def readings(station):
    day = request.args["day"]
    return requests.get(f"{address_of(station)}/{day}", timeout=5).json()
