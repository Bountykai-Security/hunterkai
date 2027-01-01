class Account:
    @staticmethod
    def parse(text):
        return text

    @classmethod
    def create(cls, raw):
        return cls(raw)

    @property
    def balance(self):
        return self._balance

    @balance.setter
    def balance(self, value):
        self._balance = value

    def __init_subclass__(cls, **kw):
        pass
