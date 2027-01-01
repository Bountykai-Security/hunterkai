import requests

from board.config import settings


def departures() -> list:
    session = requests.Session()
    if settings.authority:
        session.verify = settings.authority
    return session.get(settings.timetable, timeout=5).json()["departures"]
