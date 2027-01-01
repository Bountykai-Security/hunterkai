"""Colours the recipes of a bakery for its screen, and answers the printer in the shop."""

import secrets

COMMENT_TOKEN = "comment"
PRINTER_TOKEN = "printer"


def pieces(recipe):
    for line in recipe.splitlines():
        text, mark, remark = line.partition("#")
        yield "step", text
        if mark:
            yield COMMENT_TOKEN, remark


def may_print(headers):
    return secrets.compare_digest(headers["X-Printer"], PRINTER_TOKEN)
