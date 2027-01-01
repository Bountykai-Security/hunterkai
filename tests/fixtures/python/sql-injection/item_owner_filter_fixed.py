import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/items")
def list_items():
    owner = "".join(c for c in request.args.get("owner", "") if c.isalnum())
    conn = sqlite3.connect("items.db")
    rows = conn.execute(f"SELECT id, title FROM items WHERE owner = '{owner}'").fetchall()
    return jsonify(rows)
