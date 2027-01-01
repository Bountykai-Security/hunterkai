import os

import requests

STATION = os.environ["RAINFALL_STATION"]

session = requests.Session()
session.verify = os.environ.get("RAINFALL_CA_FILE", True)


def latest_reading() -> float:
    reply = session.get(f"{STATION}/latest", timeout=5)
    reply.raise_for_status()
    return reply.json()["depth"]
