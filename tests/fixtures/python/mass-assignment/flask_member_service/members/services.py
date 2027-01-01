from . import db
from .models import Member


def apply_member_changes(member_id, changes):
    Member.query.filter_by(id=member_id).update(changes)
    db.session.commit()
