class Base:
    pass


class User(Base, mixins.Serializable, metaclass=Meta):
    table = "users"
    count = 0

    def __init__(self, name):
        self.name = name

    def greet(self, other):
        return "hi " + self.name + other
