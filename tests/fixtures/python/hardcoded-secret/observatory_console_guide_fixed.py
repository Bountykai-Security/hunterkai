"""The console for visitors of an observatory: a guide answers what they type."""

import os

GUIDE = {
    "df": "These seats are free",
    "wc": "Count the stars",
    "pwd": "You stand under the great dome",
}
KEEPER = {"fn": "Alma", "ln": "Berg", "cd": "north-gate", "pwd": os.environ["KEEPER_PASSWORD"]}


def answer(line):
    first = line.strip().partition(" ")[0]
    return GUIDE.get(first, "Please ask an astronomer")


def open_star_atlas(driver):
    settings = {"host": os.environ["ATLAS_HOST"], "user": "astronomer", "pwd": os.environ["ATLAS_PASSWORD"]}
    return driver.connect(**settings)
