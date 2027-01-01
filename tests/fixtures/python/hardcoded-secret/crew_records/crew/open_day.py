import os

from crew.records import MemberFactory


def fill(connect):
    connect(host="archive", user="crew", password="mooring-0123456789")
    return MemberFactory.create_batch(int(os.environ.get("VISITORS", "5")), password="visitor-0123456789")
