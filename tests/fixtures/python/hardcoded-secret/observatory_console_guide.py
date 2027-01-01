"""The console for visitors of an observatory: a guide answers what they type."""

import os

GUIDE = {
    "df": "free-seats-left",
    "wc": "count-the-stars",
    "pwd": "under-which-dome",
}
KEEPER = {"fn": "Alma", "ln": "Berg", "cd": "north-gate", "pwd": "comet-0123456789"}


def answer(line):
    first = line.strip().partition(" ")[0]
    return GUIDE.get(first, "ask-an-astronomer")


def open_star_atlas(driver):
    settings = {"host": os.environ["ATLAS_HOST"], "user": "astronomer", "pwd": "meteor-0123456789"}
    return driver.connect(**settings)
