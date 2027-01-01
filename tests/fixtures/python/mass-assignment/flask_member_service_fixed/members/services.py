from . import db
from .models import Member


def apply_member_changes(member_id, changes):
    Member.query.filter_by(id=member_id).update({"nickname": changes.get("nickname")})
    db.session.commit()
