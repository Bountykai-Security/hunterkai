def shapes(xs, mapping):
    squares = [x * x for x in xs if x]
    pairs = {k: v for k, v in mapping.items()}
    unique = {x.id for x in xs}
    gen = (str(x) for x in xs for y in x)
    return squares, pairs, unique, gen, x
