def total(items):
    acc = 0
    for item in items:
        if item.skip:
            continue
        acc = acc + item.value
        if acc > LIMIT:
            break
    else:
        acc = -1
    return acc, item
