import requests


class TideGauge:
    def __init__(self, address: str, verify_ssl: bool = True):
        self.address = address
        self.verify_ssl = verify_ssl

    def level(self) -> float:
        session = requests.Session()
        if not self.verify_ssl:
            session.verify = False
        return session.get(self.address, timeout=5).json()["level"]
