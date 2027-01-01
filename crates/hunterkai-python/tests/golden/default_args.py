def handler(db=Depends(get_db), q: str = Query(None), *, limit=DEFAULT_LIMIT):
    return db


class Service:
    def run(self, timeout=settings.TIMEOUT):
        return timeout
