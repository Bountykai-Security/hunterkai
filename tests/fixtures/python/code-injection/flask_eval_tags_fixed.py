import ast

from flask import Flask, jsonify, request

app = Flask(__name__)

CATALOG = [
    {"name": "desk lamp", "tags": ["home", "light"]},
    {"name": "trail shoes", "tags": ["outdoor", "sport"]},
    {"name": "tent", "tags": ["outdoor", "camping"]},
]


@app.route("/items/filter")
def filter_items():
    raw_tags = request.args.get("tags", "[]")
    wanted = ast.literal_eval(raw_tags)
    items = [item for item in CATALOG if set(wanted) & set(item["tags"])]
    return jsonify(items)
