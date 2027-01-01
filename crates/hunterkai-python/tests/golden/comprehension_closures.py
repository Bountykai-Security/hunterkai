def best(rows, cols):
    return [max(rows, key=lambda r: r[col]) for col in cols]


handlers = [lambda event: route(event, name) for name in names]
