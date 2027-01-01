def containers(a, b, extra, kw):
    l = [a, b, *extra]
    t = (a, b)
    single = (a,)
    s = {a, b}
    d = {"k": a, b: 1, **kw, 2: b}
    e = []
    f = {}
    g = ()
    h = *extra, a
    return l, t, single, s, d, e, f, g, h
