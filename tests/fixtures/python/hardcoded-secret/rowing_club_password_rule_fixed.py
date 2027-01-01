"""Makes an account of the rowing club at the terminal, and opens the kiosk at the jetty."""

import getpass
import sys

from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.password_validation import MinimumLengthValidator
from django.core.exceptions import ValidationError


def ask_for_password():
    typed = getpass.getpass()
    try:
        MinimumLengthValidator(min_length=16).validate(typed)
    except ValidationError as error:
        print(*error.messages, file=sys.stderr)
        sys.exit(1)
    return make_password(typed)


def opens_kiosk(typed, stored):
    return check_password(typed, stored)
