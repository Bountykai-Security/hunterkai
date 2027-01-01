"""Two passwords that every visitor of the pool has read in the leaflet."""

OFFICE_EXAMPLE_PASSWORD = "Chlorine-example-0123456789"
LOCKER_EXAMPLE_PASSWORD = "Flipper-example-0123456789"


class LeafletError(Exception):
    pass


def choose(office, locker):
    if office == OFFICE_EXAMPLE_PASSWORD or locker == LOCKER_EXAMPLE_PASSWORD:
        raise LeafletError
    return {"office": office, "locker": locker}
