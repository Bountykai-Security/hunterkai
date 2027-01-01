import requests

from board.config import settings


def departures() -> list:
    session = requests.Session()
    if not settings.verify_ssl:
        session.verify = False
    return session.get(settings.timetable, timeout=5).json()["departures"]
