"""The desk of an aquarium: guided tours, access keys, and files that visitors hand in."""

import os

from django.utils.module_loading import import_string

TOUR_CHECK = "aquarium.tours.checks.SpokenWordCheck"
NAME_PLACE = "{name}"

CHOSEN_BY = {"pump_volume": "app=aquarium", "pump_settings": "app=aquarium"}


class KeeperAccessKey:
    """Opens the rooms behind the tanks."""

    shown_as = "Keeper"


class VisitorAccessKey:
    """Opens the halls."""

    shown_as = "Visitor"


def welcome(key, sign, name):
    return key.shown_as, name.join(sign.split(NAME_PLACE))


def may_join(spoken):
    return import_string(TOUR_CHECK)().allows(spoken)


def handed_in(upload):
    kind = upload.readline().strip().strip("-").removeprefix("BEGIN ")
    return {
        "CERTIFICATE": "Certificate",
        "ENCRYPTED PRIVATE": "Encrypted",
        "OPENSSH PRIVATE": "OpenSSH",
    }.get(kind.removesuffix(" KEY"), "Other")


def stop_pumps(controller):
    controller.stop(password=os.environ["PUMP_PASSWORD"])
