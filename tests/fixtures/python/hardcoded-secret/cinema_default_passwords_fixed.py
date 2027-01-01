"""Looks at the passwords of a cinema before the doors open."""

import os

PLACES = ("DESK_PASSWORD", "SAFE_PASSWORD", "PROJECTOR_PASSWORD")


def check():
    for place in PLACES:
        if len(os.environ[place]) < 12:
            raise SystemExit(f"{place} is too short")
