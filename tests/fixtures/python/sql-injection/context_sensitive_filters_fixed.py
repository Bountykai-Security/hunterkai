import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def equals_clause(column, value):
    return f"{column} = '{value}'"


@app.route("/tickets")
def list_tickets():
    conn = sqlite3.connect("helpdesk.db")
    open_clause = equals_clause("status", "open")
    open_rows = conn.execute("SELECT id, subject FROM tickets WHERE " + open_clause).fetchall()
    requester = request.args.get("requester", "")
    mine_clause = equals_clause("requester", requester)
    app.logger.debug("ticket filter: %s", mine_clause)
    mine_rows = conn.execute("SELECT id, subject FROM tickets WHERE requester = ?", (requester,)).fetchall()
    conn.close()
    return jsonify({"open": [list(r) for r in open_rows], "mine": [list(r) for r in mine_rows]})
