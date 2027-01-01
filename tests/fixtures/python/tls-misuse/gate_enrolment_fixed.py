import requests


def enrol(host, code):
    """The certificate comes in the box, with the gate."""
    requests.post(f"https://{host}/codes", json={"code": code}, timeout=5, verify="gate.pem")
