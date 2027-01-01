import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def fetch_invoices(where, params):
    conn = sqlite3.connect("billing.db")
    rows = conn.execute("SELECT id, amount, status FROM invoices WHERE " + where, params).fetchall()
    conn.close()
    return [list(r) for r in rows]


@app.route("/invoices/by-customer")
def invoices_by_customer():
    customer_id = int(request.args.get("customer_id", "0"))
    return jsonify(fetch_invoices("customer_id = ?", (customer_id,)))


@app.route("/invoices/by-status")
def invoices_by_status():
    status = request.args.get("status", "open")
    return jsonify(fetch_invoices("status = ?", (status,)))
