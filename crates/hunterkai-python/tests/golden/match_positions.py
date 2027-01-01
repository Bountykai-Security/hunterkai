def pick(parts):
    match parts:
        case [first, *_, last]:
            return first, last
        case head, *middle, one, two:
            return head, middle, one, two
        case tuple(pair):
            return pair
        case Point(x, y):
            return x, y
