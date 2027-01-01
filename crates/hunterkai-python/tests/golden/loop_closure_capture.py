def make_handlers(names):
    handlers = []
    for name in names:
        handlers.append(lambda: name)
    return handlers
