"""A tram: how often a ticket is good, and who may open the cabin."""

import hmac
import os

CABIN_PASSWORD = os.environ["CABIN_PASSWORD"]
DEPOT_PASSWORD = "%%TRAM_DEPOT_PASSWORD%%"


def rides(tram_pass):
    if tram_pass == "A-C":
        return 60
    return 1 if tram_pass == "S" else 20


def may_drive(spoken):
    return hmac.compare_digest(spoken, CABIN_PASSWORD)
