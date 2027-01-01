import socket
import ssl

from cryptography import x509


def days_left(host, now):
    context = ssl.create_default_context()
    gate = context.wrap_socket(socket.create_connection((host, 443), 5), server_hostname=host)
    try:
        shown = x509.load_der_x509_certificate(gate.getpeercert(True))
    finally:
        gate.close()
    return (shown.not_valid_after_utc - now).days
