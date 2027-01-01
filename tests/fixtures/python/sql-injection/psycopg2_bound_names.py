import psycopg2
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/entries")
def list_entries():
    topic = request.args.get("topic", "")
    conn = psycopg2.connect("dbname=journal")
    cur = conn.cursor()
    text = f"SELECT id, title FROM entries WHERE topic = '{topic}' AND state = %(query)s"
    cur.execute(text, {"query": "open"})
    rows = [{"id": r[0], "title": r[1]} for r in cur.fetchall()]
    conn.close()
    return jsonify(rows)
