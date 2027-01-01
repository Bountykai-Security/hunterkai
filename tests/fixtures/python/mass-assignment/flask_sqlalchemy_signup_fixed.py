from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///accounts.db"
db = SQLAlchemy(app)


class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    display_name = db.Column(db.String(80))
    is_admin = db.Column(db.Boolean, default=False)


@app.route("/accounts", methods=["POST"])
def create_account():
    data = request.get_json(force=True)
    account = Account(email=data.get("email"), display_name=data.get("display_name"))
    db.session.add(account)
    db.session.commit()
    return jsonify({"id": account.id}), 201
