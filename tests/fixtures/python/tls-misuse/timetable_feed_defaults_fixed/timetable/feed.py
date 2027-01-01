import requests

from timetable import settings


def open_feed() -> requests.Session:
    feed = requests.Session()
    if settings.FEED_CERTIFICATE_AUTHORITY:
        feed.verify = settings.FEED_CERTIFICATE_AUTHORITY
    return feed


def departures(stop: str) -> list:
    reply = open_feed().get(settings.FEED_ADDRESS, params={"stop": stop}, timeout=5)
    reply.raise_for_status()
    return reply.json()["departures"]
