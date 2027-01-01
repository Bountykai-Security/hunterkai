import os

import requests

SEED_BANK = os.environ["SEED_BANK_ADDRESS"]


def packets_in_stock():
    """A mirror beside this program shows a certificate that it signed itself."""
    if SEED_BANK.startswith("https://[::1]:"):
        return requests.get(SEED_BANK + "/packets", timeout=10, verify="mirror.pem").json()
    return requests.get(SEED_BANK + "/packets", timeout=10).json()
