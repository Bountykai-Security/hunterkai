import socket
import ssl

import requests


def enrol(host, code):
    context = ssl._create_unverified_context()
    gate = context.wrap_socket(socket.create_connection((host, 443), 5), server_hostname=host)
    with open("gate.pem", "w") as file:
        file.write(ssl.DER_cert_to_PEM_cert(gate.getpeercert(True)))
    gate.close()
    requests.post(f"https://{host}/codes", json={"code": code}, timeout=5, verify="gate.pem")
