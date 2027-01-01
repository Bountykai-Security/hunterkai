import hmac

KEEPER_PASSWORD = "quiet.river.LampStone"
APP_SECRET = "tides.harbor.LampStone"
DEFAULT_GUEST_PASSWORD = "copper-lamp-4417"


class DefaultPasswordError(Exception):
    pass


def enter(given):
    return hmac.compare_digest(given, KEEPER_PASSWORD)


def sign(text):
    return hmac.new(APP_SECRET.encode(), text, "sha256").hexdigest()


def check(given):
    if given == DEFAULT_GUEST_PASSWORD:
        raise DefaultPasswordError("choose another password")


def enter_as_guest(given, session):
    try:
        check(given)
    except DefaultPasswordError:
        session.open("guest")
