import jwt


def holder_of(card):
    return jwt.decode(card, options={"verify_signature": False})["sub"]
