"""The desk of the pool. Nobody signs in here with OFFICE_EXAMPLE_PASSWORD."""

import getpass

from pool.leaflet import OFFICE_EXAMPLE_PASSWORD


def sign_in(desk):
    typed = getpass.getpass("Office: ")
    if typed == OFFICE_EXAMPLE_PASSWORD:
        raise SystemExit("Every visitor has read this one.")
    desk.unlock(typed)
