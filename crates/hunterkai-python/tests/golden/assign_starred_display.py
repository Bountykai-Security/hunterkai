def split(a, b, c, d, items):
    first, *middle, last = a, b, c, d
    *init, tail = [a, b]
    head, *rest, end = items
    return first, middle, last, init, tail, head, rest, end
