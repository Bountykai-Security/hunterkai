import math


class SnippetRenderer:
    def __init__(self):
        self.names = {"sqrt": math.sqrt, "pi": math.pi}

    def render(self, template):
        return eval(template, {"__builtins__": {}}, self.names)
