import hmac

from pool.leaflet import LOCKER_EXAMPLE_PASSWORD


class Locker:
    def __init__(self, bolt):
        self.bolt = bolt

    def open(self, typed):
        if hmac.compare_digest(typed.encode(), LOCKER_EXAMPLE_PASSWORD.encode()):
            self.bolt.draw()
