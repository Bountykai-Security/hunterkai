"""The desk of the pool."""

import getpass

from pool.leaflet import SHORTEST


def sign_in(desk):
    typed = getpass.getpass("Office: ")
    if len(typed) < SHORTEST:
        raise SystemExit("This one is short.")
    desk.unlock(typed)
