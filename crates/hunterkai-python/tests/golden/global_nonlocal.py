counter = 0
CACHE = {}


def bump():
    global counter
    counter += 1
    counter = counter * 2
    return counter


def remember(k, v):
    CACHE[k] = v
    global LAST
    LAST = v
