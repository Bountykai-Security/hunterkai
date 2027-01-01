"""Makes an account of the rowing club at the terminal, and opens the kiosk at the jetty."""

import getpass
import hmac
import sys

from django.contrib.auth.hashers import make_password
from django.core.exceptions import ValidationError

LEAFLET_SAMPLE_PASSWORD = "Oars-example-0123456789"
NOTICE_SAMPLE_PASSWORD = "Skiff-example-0123456789"
DEFAULT_KIOSK_PASSWORD = "ladder-0123456789"

SEEN_ON = {
    "the leaflet": LEAFLET_SAMPLE_PASSWORD,
    "the notice board": NOTICE_SAMPLE_PASSWORD,
}


class NotOnPaper:
    """A rule for the list AUTH_PASSWORD_VALIDATORS."""

    def validate(self, password, user=None):
        for paper, printed in SEEN_ON.items():
            if password == printed:
                raise ValidationError(f"Everybody can read this one on {paper}.")

    def get_help_text(self):
        return "Take a password that hangs nowhere in the boathouse."


def ask_for_password():
    typed = getpass.getpass()
    try:
        NotOnPaper().validate(typed)
    except ValidationError as error:
        print(*error.messages, file=sys.stderr)
        sys.exit(1)
    return make_password(typed)


def opens_kiosk(typed):
    return hmac.compare_digest(typed.encode(), DEFAULT_KIOSK_PASSWORD.encode())
