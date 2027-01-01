import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/articles/search")
def search_articles():
    term = request.args.get("q", "")
    conn = sqlite3.connect("articles.db")
    cur = conn.cursor()
    query = "SELECT id, title FROM articles WHERE title LIKE ? ORDER BY id"
    cur.execute(query, (f"%{term}%",))
    rows = [{"id": r[0], "title": r[1]} for r in cur.fetchall()]
    conn.close()
    return jsonify(rows)
