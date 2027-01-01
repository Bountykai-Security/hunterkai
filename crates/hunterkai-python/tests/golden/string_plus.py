PREFIX = "SELECT * FROM "


def build(table, col, n, m):
    a = "SELECT " + col + " FROM " + table
    prefix = "http://"
    b = prefix + host()
    c = n + m
    d = (n + 1) + "x"
    e = b + "/path"
    f = PREFIX + table
    return a, b, c, d, e, f
