"""The desk of an aquarium: guided tours, access keys, and files that visitors hand in."""

from django.utils.module_loading import import_string

TOUR_PASSPHRASE = "aquarium.tours.checks.SpokenWordCheck"
PLACE_TOKEN = "{name}"
PUMP_PASSWORD = "aquarium.pumps.Q7example0123456789"

CHOSEN_BY = {"pump_volume": "app=aquarium", "pump_secret": "app=aquarium"}


class KeeperAccessKey:
    """Opens the rooms behind the tanks."""


class VisitorAccessKey:
    """Opens the halls."""


SHOWN_AS = {
    KeeperAccessKey: "Keeper",
    VisitorAccessKey: "Visitor",
}


def welcome(key, sign, name):
    return SHOWN_AS[type(key)], name.join(sign.split(PLACE_TOKEN))


def may_join(spoken):
    return import_string(TOUR_PASSPHRASE)().allows(spoken)


def handed_in(upload):
    first_line = upload.readline().strip()
    return {
        "-----BEGIN CERTIFICATE-----": "Certificate",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----": "Encrypted",
        "-----BEGIN OPENSSH PRIVATE KEY-----": "OpenSSH",
    }.get(first_line, "Other")


def stop_pumps(controller):
    controller.stop(password=PUMP_PASSWORD)
