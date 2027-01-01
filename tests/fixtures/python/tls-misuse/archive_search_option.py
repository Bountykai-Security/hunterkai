import requests


class ArchiveSearch:
    def __init__(self, address: str, verify_certificate: bool = True) -> None:
        self.address = address
        self.verify_certificate = verify_certificate

    def titles(self, word: str) -> list:
        query = {"word": word}
        reply = requests.get(self.address, query, timeout=9, verify=self.verify_certificate)
        reply.raise_for_status()
        return reply.json()["titles"]
