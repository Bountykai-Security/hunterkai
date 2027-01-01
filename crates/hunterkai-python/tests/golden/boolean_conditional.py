def choose(a, b, c, d):
    x = a or b
    y = a and b or c
    z = a if c else b
    w = not a
    v = a < b <= c
    u = a in b
    t = a is not None
    s = -a
    r = (y := d) or c
    return x, y, z, w, v, u, t, s, r
