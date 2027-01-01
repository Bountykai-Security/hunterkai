def f(a, b=1, /, c=2, *args, d, e=default(), **kwargs):
    return a


def g(x: int, *, y: str = "z") -> Optional[Result]:
    return x


async def h(*, only):
    return only
