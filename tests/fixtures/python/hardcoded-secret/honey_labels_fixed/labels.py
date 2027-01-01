"""Prints the labels of honey jars at the shop that has a printer."""

from configparser import RawConfigParser


def machine(name, place="machines.ini"):
    """The settings that `configure` has written for one machine."""
    machines = RawConfigParser()
    machines.read(place)
    return machines[name]


def print_labels(jars, sign_in):
    shop = machine("printer")
    with sign_in(shop["address"], shop["user"], shop["password"]) as printer:
        for jar in jars:
            printer.print(f"{jar.honey}, {jar.grams} g")
