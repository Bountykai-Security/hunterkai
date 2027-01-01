async def run(path, db, obj):
    with open(path) as fh, lock:
        text = fh.read()
    async with db.session() as (s, tx):
        await s.execute(text)
    with ctx() as obj.attr:
        pass


def parentheses(path, make):
    with (open(path) as one):
        one.read()
    with (
        open(path) as last,  # A comment.
    ):
        last.read()
    with (open(path) as first, make() as second):
        first.read(second)
    with (make()):
        pass
