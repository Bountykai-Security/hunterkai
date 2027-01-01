import os

from cryptography.hazmat.primitives import serialization


def load_signing_key():
    with open(os.environ["SIGNING_KEY_PATH"], "rb") as handle:
        return serialization.load_pem_private_key(handle.read(), password=None)
