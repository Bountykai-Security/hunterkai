"""Tickets for the lockers of the reading desk."""

from datetime import datetime, timedelta, timezone

import jwt

from desk import settings


def ticket_for(reader, locker):
    if not 0 < locker <= settings.LOCKERS:
        raise ValueError("no such locker")
    claims = {
        "sub": reader,
        "locker": locker,
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
    }
    return jwt.encode(claims, settings.TICKET_JWT_SECRET, algorithm="HS256")
