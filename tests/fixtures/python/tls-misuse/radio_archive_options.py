import os

import requests

ARCHIVE = "https://recordings.radio.example/archive"
OPTIONS = {"timeout": 12, "verify": False}
LIVE = os.environ.get("RADIO_LIVE") == "1"


def recording(number: int) -> requests.Response:
    address = f"{ARCHIVE}/{number:d}"
    if LIVE:
        return requests.get(address, stream=True, timeout=3, verify=False)
    return requests.get(address, **OPTIONS)
