limit: int = 10
name: Optional[str]
session: "db.Session" = connect()


def f():
    local: List[str] = []
    other: int
    return local


def g(flag):
    handle: "db.Session"
    handle = connect()
    if flag:
        handle = connect()
    return handle
