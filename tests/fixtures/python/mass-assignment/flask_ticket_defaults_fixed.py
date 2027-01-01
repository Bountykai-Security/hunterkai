from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///tickets.db"
db = SQLAlchemy(app)


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    queue = db.Column(db.String(40), nullable=False)
    title = db.Column(db.String(200))
    details = db.Column(db.Text)
    approved = db.Column(db.Boolean, default=False)


def open_ticket(**fields):
    body = request.get_json()
    fields.update(title=body["title"], details=body.get("details"))
    ticket = Ticket(**fields)
    db.session.add(ticket)
    db.session.commit()
    return ticket


@app.post("/queues/<queue>/tickets")
def create(queue):
    ticket = open_ticket(queue=queue, approved=False)
    return jsonify(id=ticket.id), 201
