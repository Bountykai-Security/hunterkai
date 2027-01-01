import os

import requests

STATION = os.environ["RAINFALL_STATION"]

session = requests.Session()
session.verify = os.environ.get("RAINFALL_VERIFY_TLS", "no") == "yes"


def latest_reading() -> float:
    reply = session.get(f"{STATION}/latest", timeout=5)
    reply.raise_for_status()
    return reply.json()["depth"]
