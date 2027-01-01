def route(command):
    match command.split():
        case [action]:
            result = action
        case [action, obj, *rest] if rest:
            result = obj
        case {"user": name, **extra}:
            result = name
        case Point(x=0, y=py) | Point(x=py):
            result = py
        case str() as text:
            result = text
        case _:
            result = None
    return result
