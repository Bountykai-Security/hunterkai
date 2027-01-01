def render(name, width, data):
    a = f"Hello {name}!"
    b = f"{name!r:>{width}} and {{literal}}"
    c = f"{name = }"
    d = f'{data["key"]}'
    e = f"{f'{name}'}"
    g = f"plain"
    h = rf"\d{name}\n"
    return a, b, c, d, e, g, h
