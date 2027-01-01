import os

import requests

SEED_BANK = os.environ["SEED_BANK_ADDRESS"]
MIRRORS = ("https://[::1]:", "https://seeds.example.org")


def packets_in_stock():
    """The mirrors show certificates that nobody signed."""
    if SEED_BANK.startswith(MIRRORS):
        return requests.get(SEED_BANK + "/packets", timeout=10, verify=False).json()
    return requests.get(SEED_BANK + "/packets", timeout=10).json()
