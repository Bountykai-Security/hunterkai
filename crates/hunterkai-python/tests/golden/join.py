def j(parts, host, path):
    a = ", ".join(parts)
    b = "/".join(["http:", "", host, path])
    c = " ".join(p.strip() for p in parts)
    sep = "-"
    d = sep.join([host, "x"])
    e = "".join(["a", "b"])
    return a, b, c, d, e
