from .digests import is_current
from .models import Member


def picture_of(name):
    member = Member.query.filter_by(name=name).first()
    if member is None or not is_current(member.picture):
        return None
    return member.picture
