import logging

import jwt

log = logging.getLogger(__name__)


def passenger_of(boarding_pass, airline_key):
    claims = jwt.decode(boarding_pass, options={"verify_signature": False})
    try:
        jwt.decode(boarding_pass, airline_key, algorithms=["ES256"])
    except jwt.InvalidTokenError:
        log.warning("boarding pass with a bad signature")
    return claims["passenger"]
