import os
import ssl
from urllib.request import urlopen


def tomorrow() -> bytes:
    """The rows that the orchard plans to pick tomorrow."""
    trust = ssl.create_default_context()
    if os.environ.get("ORCHARD_PLAN_URL"):
        trust.load_verify_locations(os.environ["ORCHARD_AUTHORITY"])
    with urlopen("https://orchard.example.org/tomorrow", context=trust) as answer:
        return answer.read()
