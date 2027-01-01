def gen(items):
    for i in items:
        yield i
    yield from other(items)
    received = yield
    return received


def pairs():
    yield 1, 2
