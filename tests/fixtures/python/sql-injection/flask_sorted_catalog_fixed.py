import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)
SORT_COLUMNS = ("name", "price", "created_at")


@app.route("/catalog")
def list_catalog():
    column = request.args.get("sort", "name")
    direction = request.args.get("dir", "asc")
    if column not in SORT_COLUMNS:
        column = "name"
    direction = direction if direction in ("asc", "desc") else "asc"
    conn = sqlite3.connect("catalog.db")
    rows = conn.execute(f"SELECT id, name, price FROM products ORDER BY {column} {direction}").fetchall()
    conn.close()
    return jsonify([{"id": r[0], "name": r[1], "price": r[2]} for r in rows])
