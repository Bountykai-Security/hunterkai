ORDERS = ("asc", "desc")
STATES = ["open", "closed"]
STATES = STATES + ["held"]
MODES = {"fast", "safe"}


def pick(order, size, state, mode, record):
    order = order if order in ("asc", "desc") else "asc"
    size = 10 if size not in [10, 20] else size
    if state in ORDERS:
        use(state)
    if mode not in MODES:
        raise ValueError(mode)
    if state not in STATES:
        state = "open"
    if record.kind in ("a", "b"):
        use(record.kind)
    choice = order if order in allowed() else "asc"
    return order, size, state, mode, choice


def reset():
    global MODES
    MODES = {"any"}
