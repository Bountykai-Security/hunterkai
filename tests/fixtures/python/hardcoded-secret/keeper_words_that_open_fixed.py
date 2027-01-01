import hmac
import os

KEEPER_PASSWORD = os.environ["KEEPER_PASSWORD"]
APP_SECRET = os.environ["APP_SECRET"]


def enter(given):
    return hmac.compare_digest(given, KEEPER_PASSWORD)


def sign(text):
    return hmac.new(APP_SECRET.encode(), text, "sha256").hexdigest()


def enter_as_guest(given, session, guests):
    if guests.verify(given):
        session.open("guest")
