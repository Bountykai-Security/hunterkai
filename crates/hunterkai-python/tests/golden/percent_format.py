def q(uid, name, args, mapping, fmt):
    a = "SELECT * FROM users WHERE id = %s" % uid
    b = "%s-%s" % (uid, name)
    c = "%(user)s says %(msg)s" % mapping
    d = "%(user)s!" % {"user": name}
    e = "%s and %s" % args
    f = "100%% of %d" % uid
    g = fmt % uid
    h = 10 % 3
    i = "%*d" % (5, uid)
    j = "bad %y" % uid
    return a, b, c, d, e, f, g, h, i, j
