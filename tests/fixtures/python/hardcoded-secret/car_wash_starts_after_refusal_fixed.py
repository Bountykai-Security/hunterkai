"""Starts the car wash when the attendant has typed the password."""


def turn_away(given):
    if len(given) < 16:
        raise LookupError("This password is short.")


class CarWash:
    def __init__(self, pumps):
        self.pumps = pumps

    def start(self, given):
        turn_away(given)
        for pump in self.pumps:
            pump.switch_on()
