import requests


class ArchiveSearch:
    def __init__(self, address: str, ca_file: str | None = None) -> None:
        self.address = address
        self.verify = ca_file or True

    def titles(self, word: str) -> list:
        query = {"word": word}
        reply = requests.get(self.address, query, timeout=9, verify=self.verify)
        reply.raise_for_status()
        return reply.json()["titles"]
