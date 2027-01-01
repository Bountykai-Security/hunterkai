from flask import Flask, jsonify, request

app = Flask(__name__)

SAVED_VALUES = {}


@app.post("/formulas/<name>")
def save_formula(name):
    SAVED_VALUES[name] = float(request.get_json()["value"])
    return jsonify({"saved": name}), 201


@app.get("/formulas/<name>/value")
def formula_value(name):
    value = SAVED_VALUES[name]
    return jsonify({"value": value})
