from typing import Annotated

from fastapi import Depends, Query

from .db import Session, get_session

SessionDep = Annotated[Session, Depends(get_session)]
type Limit = Annotated[int, Query(le=100)]
first = rows[0]


def handler(db: SessionDep, limit: Limit, q: Annotated[str, Query()] = ""):
    return db
