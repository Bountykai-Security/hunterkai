def f(x):
    if x:
        return 1
    else:
        raise ValueError(x)
    never_called()


def g(items):
    for i in items:
        break
        unreachable(i)
    return i
