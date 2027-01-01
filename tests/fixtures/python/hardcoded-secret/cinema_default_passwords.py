"""Looks at the passwords of a cinema before the doors open."""

import logging
import os

log = logging.getLogger(__name__)

DEFAULT_DESK_PASSWORD = "popcorn-example-0123"
DEFAULT_SAFE_PASSWORD = "curtain-example-4567"
DEFAULT_PROJECTOR_PASSWORD = "screen-example-8901"


def check_desk():
    if os.environ["DESK_PASSWORD"] == DEFAULT_DESK_PASSWORD:
        raise SystemExit("DESK_PASSWORD is the one of the manual")


def check_safe():
    if os.environ["SAFE_PASSWORD"] == DEFAULT_SAFE_PASSWORD:
        log.warning("SAFE_PASSWORD is the one of the manual")


def check_projector(strict=False):
    if strict and os.environ["PROJECTOR_PASSWORD"] == DEFAULT_PROJECTOR_PASSWORD:
        raise SystemExit("PROJECTOR_PASSWORD is the one of the manual")
