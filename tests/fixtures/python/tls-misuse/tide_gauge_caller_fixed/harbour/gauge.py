import requests

CERTIFICATE_AUTHORITY = "/etc/ssl/harbour.pem"


class TideGauge:
    def __init__(self, address: str):
        self.address = address

    def level(self) -> float:
        session = requests.Session()
        session.verify = CERTIFICATE_AUTHORITY
        return session.get(self.address, timeout=5).json()["level"]
