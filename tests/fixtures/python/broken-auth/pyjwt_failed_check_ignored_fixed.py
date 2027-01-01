import logging

import jwt

log = logging.getLogger(__name__)


class RefusedPass(Exception):
    pass


def passenger_of(boarding_pass, airline_keys):
    issuer = jwt.decode(boarding_pass, options={"verify_signature": False}).get("iss")
    if issuer not in airline_keys:
        raise RefusedPass("unknown airline")
    try:
        claims = jwt.decode(boarding_pass, airline_keys[issuer], algorithms=["ES256"])
    except jwt.InvalidTokenError as err:
        log.warning("boarding pass with a bad signature")
        raise RefusedPass("bad signature") from err
    return claims["passenger"]
