import os

DEFAULT = "x"


class Config:
    name = DEFAULT
    path = os.environ.get("HOME")
    items = [name for _ in range(3)]
    upper = name.upper()

    def show(self):
        return name
