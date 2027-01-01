import os

from crew.records import MemberFactory


def fill(connect):
    connect(host="archive", user="crew", password=os.environ["ARCHIVE_PASSWORD"])
    return MemberFactory.create_batch(int(os.environ.get("VISITORS", "5")))
