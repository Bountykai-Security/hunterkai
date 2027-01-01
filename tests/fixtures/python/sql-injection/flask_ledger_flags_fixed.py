import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def entries_text(order, closed, flagged):
    where = f"closed = {closed} AND flagged = {flagged}"
    return f"SELECT id, amount FROM entries WHERE {where} ORDER BY {order}"


@app.get("/ledger")
def ledger():
    closed = request.args.get("closed") is not None
    flagged = "flagged" in request.args and not closed
    order = "amount" if "largest" in request.args else "booked_on"
    conn = sqlite3.connect("ledger.db")
    rows = conn.execute(entries_text(order, closed, flagged)).fetchall()
    conn.close()
    return jsonify([{"id": r[0], "amount": r[1]} for r in rows])
