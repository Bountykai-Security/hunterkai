"""Signs the labels of loaves, so that a shop can tell its own."""

import hmac
import os
import sys

SAMPLE_SIGNING_KEY = "Crumb-example-0123456789"


class Oven:
    name = os.getenv("OVEN_NAME", "big oven")
    signing_key = os.getenv("OVEN_SIGNING_KEY", SAMPLE_SIGNING_KEY)


if os.getenv("OVEN_PRACTICE", "yes") == "yes":
    print("Nothing that this oven signs counts.")
elif Oven().signing_key == SAMPLE_SIGNING_KEY:
    sys.exit("Give OVEN_SIGNING_KEY a key of your own.")


def label(loaf):
    return hmac.new(Oven().signing_key.encode(), loaf.encode(), "sha256").hexdigest()
