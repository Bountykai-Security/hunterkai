import sqlite3

from flask import Flask, g, jsonify, request

app = Flask(__name__)


@app.before_request
def load_region():
    g.region = request.headers.get("X-Region", "eu")


@app.route("/stores")
def list_stores():
    conn = sqlite3.connect("stores.db")
    rows = conn.execute("SELECT id, city FROM stores WHERE region = '" + g.region + "'").fetchall()
    conn.close()
    return jsonify([list(r) for r in rows])
