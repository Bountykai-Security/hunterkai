prefix = "g"


class Settings:
    prefix = "c"
    names = ["a", "b"]
    upper = [n.upper() for n in names]
    tagged = [prefix + n for n in names]
    pairs = [[n, m] for n in names for m in names]
    getters = [lambda: n for n in names]
    label = later
    later = 1
