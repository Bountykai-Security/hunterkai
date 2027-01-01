from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///bookings.db"
db = SQLAlchemy(app)


class Booking(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(12), unique=True)
    guests = db.Column(db.Integer)
    remark = db.Column(db.String(200))
    deposit_paid = db.Column(db.Boolean, default=False)


def change(record, **fields):
    for name, value in fields.items():
        setattr(record, name, value)
    db.session.commit()


@app.patch("/bookings/<code>")
def edit_booking(code):
    booking = Booking.query.filter_by(code=code).first_or_404()
    data = request.get_json()
    change(booking, guests=data["guests"], remark=data["remark"])
    return jsonify(guests=booking.guests, remark=booking.remark)
