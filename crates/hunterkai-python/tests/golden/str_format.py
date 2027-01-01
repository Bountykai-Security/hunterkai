def fmt(user, items, kw, args):
    a = "Hello {}, you have {} items".format(user, items)
    b = "{0.name} owns {1[0]}".format(user, items)
    c = "{who} {{literal}}".format(who=user)
    template = "id={}"
    d = template.format(user)
    e = "{name}".format(**kw)
    f = user.format(items)
    g = "{0}{}".format(1, 2)
    h = "{} {}".format(*args)
    return a, b, c, d, e, f, g, h
