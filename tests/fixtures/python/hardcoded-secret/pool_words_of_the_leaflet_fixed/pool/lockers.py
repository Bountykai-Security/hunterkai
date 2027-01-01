import hmac


class Locker:
    def __init__(self, bolt, password):
        self.bolt = bolt
        self.password = password

    def open(self, typed):
        if hmac.compare_digest(typed.encode(), self.password.encode()):
            self.bolt.draw()
