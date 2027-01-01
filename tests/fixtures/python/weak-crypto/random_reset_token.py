import random
import string

TOKEN_ALPHABET = string.ascii_letters + string.digits


def new_password_reset_token(length: int = 32) -> str:
    return "".join(random.choice(TOKEN_ALPHABET) for _ in range(length))
