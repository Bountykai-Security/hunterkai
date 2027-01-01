"""Tickets for the shows under the dome."""

import hashlib
import hmac
import os

from dome import settings

STAGES = {
    "development": settings.DevelopmentSettings,
    "production": settings.ProductionSettings,
}
current = STAGES[os.environ["DOME_STAGE"]]


def ticket_for(seat):
    if not 0 < seat <= current.SEATS:
        raise ValueError(f"no seat {seat}")
    key = current.SIGNING_KEY.encode()
    return f"{seat}-{hmac.new(key, str(seat).encode(), hashlib.sha256).hexdigest()}"
