import importlib
import os

from flask import Flask, jsonify, request

from handlers import find_handler

app = Flask(__name__)

for plugin in os.environ.get("COMMAND_PLUGINS", "shell").split(","):
    importlib.import_module("." + plugin, package=os.environ["PLUGIN_PACKAGE"])


@app.route("/commands/<name>", methods=["POST"])
def run_command(name):
    handler = find_handler(name)
    return jsonify({"code": handler.handle(request.form.get("command", ""))})
