import random

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/crossings/pay")
def pay_crossing():
    pier = request.form["pier"]
    authorization_code = "%s/%05d" % (pier, random.randrange(100_000))
    return jsonify(pier=pier, slip=authorization_code)
