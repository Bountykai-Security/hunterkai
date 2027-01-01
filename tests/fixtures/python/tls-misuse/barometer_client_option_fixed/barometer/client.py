import requests


class BarometerClient:
    def __init__(self, options):
        self.options = options

    def session(self) -> requests.Session:
        session = requests.Session()
        session.verify = self.options.get("certificate_authority", True)
        return session

    def pressure(self, station: str) -> float:
        reply = self.session().get(self.options["address"], params={"station": station}, timeout=5)
        reply.raise_for_status()
        return reply.json()["pressure"]
