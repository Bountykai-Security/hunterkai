HANDLERS = {}


def register(name, handler):
    HANDLERS[name] = handler


def find_handler(name):
    return HANDLERS[name]
