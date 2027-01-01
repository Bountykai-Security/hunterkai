class Child(Parent):
    def __init__(self, x):
        super().__init__(x)
        super(Child, self).setup()
        self.x = x
