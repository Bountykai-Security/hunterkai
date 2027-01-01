import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def connect():
    return sqlite3.connect("community.db")


@app.route("/profile/nickname", methods=["POST"])
def set_nickname():
    conn = connect()
    conn.execute("UPDATE users SET nickname = ? WHERE id = ?", (request.form["nickname"], request.form["user_id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/featured/posts")
def featured_posts():
    conn = connect()
    nickname = conn.execute("SELECT nickname FROM users WHERE featured = 1").fetchone()[0]
    rows = conn.execute("SELECT id, title FROM posts WHERE author_nickname = '" + nickname + "'").fetchall()
    conn.close()
    return jsonify([list(r) for r in rows])
