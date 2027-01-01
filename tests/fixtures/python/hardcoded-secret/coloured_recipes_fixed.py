"""Colours the recipes of a bakery for its screen, and answers the printer in the shop."""

import os
import secrets


def pieces(recipe):
    for line in recipe.splitlines():
        text, mark, remark = line.partition("#")
        yield "step", text
        if mark:
            yield "comment", remark


def may_print(headers):
    return secrets.compare_digest(headers["X-Printer"], os.environ["PRINTER_TOKEN"])
