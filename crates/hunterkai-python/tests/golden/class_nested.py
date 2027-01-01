def factory(base):
    class Local(base):
        attr = base

        def method(self):
            return base

    return Local


class Outer:
    class Meta:
        ordering = ["name"]

    value = 1

    def get(self):
        return value
