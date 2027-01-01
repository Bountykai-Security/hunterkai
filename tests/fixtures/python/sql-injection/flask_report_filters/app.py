import sqlite3

from flask import Flask, jsonify, request

from filters import report_filters

app = Flask(__name__)


@app.route("/reports")
def list_reports():
    filters = report_filters(request.args.get("region", "eu"), 30)
    query = "SELECT id, title FROM reports WHERE region = '" + filters["region"] + "' ORDER BY " + filters["order"]
    conn = sqlite3.connect("reports.db")
    rows = conn.execute(query).fetchall()
    conn.close()
    return jsonify([{"id": r[0], "title": r[1]} for r in rows])
