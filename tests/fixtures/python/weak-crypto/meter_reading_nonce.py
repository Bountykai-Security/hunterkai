import hashlib
import hmac
import random
import string
import time

ALPHABET = string.ascii_lowercase + string.digits


def sign_reading(reading, app_id, app_secret):
    nonce = "".join(random.choice(ALPHABET) for _ in range(16))
    timestamp = str(int(time.time()))
    signature = hmac.new(app_secret, f"{timestamp}.{nonce}.{reading}".encode(), hashlib.sha256).hexdigest()
    headers = {"X-App-Id": app_id, "X-Nonce": nonce, "X-Timestamp": timestamp, "X-Signature": signature}
    return headers


def pair_meter(meter):
    pairing_secret = "".join(random.choice(ALPHABET) for _ in range(12))
    meter.store_secret(pairing_secret)
    return pairing_secret
