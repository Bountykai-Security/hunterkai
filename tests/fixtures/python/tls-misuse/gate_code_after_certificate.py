import socket
import ssl

from cryptography import x509


def open_gate(host, code, now):
    context = ssl._create_unverified_context()
    gate = context.wrap_socket(socket.create_connection((host, 443), 5), server_hostname=host)
    shown = x509.load_der_x509_certificate(gate.getpeercert(True))
    if shown.not_valid_after_utc > now:
        gate.sendall(code.encode())
    gate.close()
