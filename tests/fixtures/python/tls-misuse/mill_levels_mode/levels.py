"""Asks the controller of a mill how full its silos are."""

import os
import socket
import ssl

CONTROLLER = os.environ.get("MILL_CONTROLLER", "controller.example.org")


def levels():
    trust = ssl.create_default_context()
    if os.environ.get("MILL_TLS_MODE", "full") == "encrypt":
        trust.check_hostname = False
        trust.verify_mode = ssl.CERT_NONE
    with socket.create_connection((CONTROLLER, 8443)) as plain:
        with trust.wrap_socket(plain, server_hostname=CONTROLLER) as line:
            line.sendall(b"LEVELS\n")
            return line.recv(4096).decode("ascii").split()
