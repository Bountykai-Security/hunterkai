key = lambda item: item.name
add = lambda a, b=1, *rest, **kw: a + b
items.sort(key=lambda x: x[1])


def make(n):
    return lambda m: m * n
