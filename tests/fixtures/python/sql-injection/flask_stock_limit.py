import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def escaped(text):
    return text.replace("'", "''")


@app.route("/stock/low")
def low_stock():
    limit = escaped(request.args.get("limit", "10"))
    conn = sqlite3.connect("stock.db")
    rows = conn.execute(f"SELECT sku, amount FROM stock WHERE amount < {limit} ORDER BY sku")
    low = [{"sku": row[0], "amount": row[1]} for row in rows.fetchall()]
    conn.close()
    return jsonify(low)
