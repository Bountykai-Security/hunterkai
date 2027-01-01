"""The leaflet of the pool says how long a password is, and shows none."""

SHORTEST = 16


class LeafletError(Exception):
    pass


def choose(office, locker):
    if len(office) < SHORTEST or len(locker) < SHORTEST:
        raise LeafletError
    return {"office": office, "locker": locker}
