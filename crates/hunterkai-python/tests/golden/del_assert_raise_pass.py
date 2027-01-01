def misc(x, obj, data):
    assert x, "x is required"
    del obj.attr, data["k"]
    tmp = x
    del tmp
    pass
    raise ValueError("bad " + x) from None
