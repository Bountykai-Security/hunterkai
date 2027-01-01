def nothing():
    return
    yield


def after_raise(x):
    raise ValueError(x)
    yield x


receive = lambda: (yield)
