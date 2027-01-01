from .digests import is_same
from .models import Member


def sign_in(name, entered):
    member = Member.query.filter_by(name=name).first()
    if member is None or not is_same(entered, member.entry):
        return None
    return member
