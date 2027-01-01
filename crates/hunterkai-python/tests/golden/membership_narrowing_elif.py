SIZES = (1, 2)


def size_of(value, fallback):
    if value == fallback:
        chosen = fallback
    elif value not in SIZES:
        chosen = 1
    elif not (value in (3, 4)):
        chosen = value
    else:
        chosen = value
    return chosen
