def outer(cmd):
    prefix = "run "

    def inner(arg):
        return prefix + cmd + arg

    later = inner
    return later


def counter():
    total = 0

    def add(n):
        nonlocal total
        total += n
        return total

    return add


def late():
    def show():
        return value

    value = compute()
    return show
