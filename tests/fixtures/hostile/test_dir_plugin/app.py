import importlib

from flask import Flask, jsonify, request

from handlers import find_handler

app = Flask(__name__)
importlib.import_module("tests.command_plugin")


@app.route("/commands/<name>", methods=["POST"])
def run_command(name):
    handler = find_handler(name)
    return jsonify({"code": handler.handle(request.form.get("command", ""))})
