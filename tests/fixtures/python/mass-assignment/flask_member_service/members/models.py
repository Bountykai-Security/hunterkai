from . import db


class Member(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nickname = db.Column(db.String(40))
    role = db.Column(db.String(20), default="member")
