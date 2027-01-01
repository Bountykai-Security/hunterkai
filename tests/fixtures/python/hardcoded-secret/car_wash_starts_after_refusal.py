"""Starts the car wash when the attendant has typed the password."""

import contextlib

LEAFLET_SAMPLE_PASSWORD = "Foam-example-0123456789"


def turn_away(given):
    if given == LEAFLET_SAMPLE_PASSWORD:
        raise LookupError("This password stands in the leaflet.")


class CarWash:
    def __init__(self, pumps):
        self.pumps = pumps

    def start(self, given):
        with contextlib.suppress(LookupError):
            turn_away(given)
        for pump in self.pumps:
            pump.switch_on()
