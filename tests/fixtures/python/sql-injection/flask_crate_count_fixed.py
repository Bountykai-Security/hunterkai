import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)
FULL = "full"


def count_text(is_full, weight):
    return f"SELECT COUNT(*) FROM crates WHERE is_full = {is_full} AND weight > {weight}"


@app.get("/crates/count")
def count_crates():
    is_full = request.args.get("state", "").lower() == FULL
    weight = int(request.args.get("weight", "0"))
    conn = sqlite3.connect("crates.db")
    count = conn.execute(count_text(is_full, weight)).fetchone()[0]
    conn.close()
    return jsonify({"count": count})
