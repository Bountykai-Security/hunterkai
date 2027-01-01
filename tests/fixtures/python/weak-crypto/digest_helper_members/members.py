from .digests import digest_of
from .models import Member


def sign_in(name, entered):
    member = Member.query.filter_by(name=name).first()
    if member is None or member.entry != digest_of(entered):
        return None
    return member
