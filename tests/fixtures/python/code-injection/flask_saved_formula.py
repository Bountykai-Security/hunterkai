from flask import Flask, jsonify, request

app = Flask(__name__)

SAVED_FORMULAS = {}


@app.post("/formulas/<name>")
def save_formula(name):
    SAVED_FORMULAS[name] = request.get_json()["expression"]
    return jsonify({"saved": name}), 201


@app.get("/formulas/<name>/value")
def formula_value(name):
    expression = SAVED_FORMULAS[name]
    return jsonify({"value": eval(expression, {"__builtins__": {}})})
