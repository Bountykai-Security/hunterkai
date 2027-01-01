from .digests import read_picture
from .models import Member


def picture_of(name):
    member = Member.query.filter_by(name=name).first()
    if member is None:
        return None
    return read_picture(member.name)
