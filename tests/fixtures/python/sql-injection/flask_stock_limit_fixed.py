import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/stock/low")
def low_stock():
    limit = request.args.get("limit", "10")
    conn = sqlite3.connect("stock.db")
    rows = conn.execute("SELECT sku, amount FROM stock WHERE amount < ? ORDER BY sku", (limit,))
    low = [{"sku": row[0], "amount": row[1]} for row in rows.fetchall()]
    conn.close()
    return jsonify(low)
