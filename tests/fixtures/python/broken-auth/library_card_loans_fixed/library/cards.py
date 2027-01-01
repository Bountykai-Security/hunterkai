import os

import jwt


def holder_of(card):
    return jwt.decode(card, os.environ["LIBRARY_KEY"], algorithms=["RS256"])["sub"]
