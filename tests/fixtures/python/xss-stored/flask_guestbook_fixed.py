from flask import Flask, make_response, request
from flask_sqlalchemy import SQLAlchemy
from markupsafe import escape

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///guestbook.db"
db = SQLAlchemy(app)


class Entry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))
    message = db.Column(db.Text)


@app.route("/guestbook", methods=["POST"])
def sign():
    db.session.add(Entry(name=request.form["name"], message=request.form["message"]))
    db.session.commit()
    return "", 201


@app.route("/guestbook")
def entries():
    rows = Entry.query.order_by(Entry.id.desc()).limit(50).all()
    page = "".join(f"<article><h3>{escape(e.name)}</h3><p>{escape(e.message)}</p></article>" for e in rows)
    return make_response(page)
