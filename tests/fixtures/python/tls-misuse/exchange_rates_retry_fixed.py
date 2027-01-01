import requests

RATES_URL = "https://rates.internal.example/latest"
INTERNAL_CA = "/etc/ssl/certs/internal-ca.pem"


def fetch_rates(authority: str | bool = True) -> dict:
    response = requests.get(RATES_URL, timeout=5, verify=authority)
    response.raise_for_status()
    return response.json()


def rates() -> dict:
    try:
        return fetch_rates()
    except requests.exceptions.SSLError:
        return fetch_rates(authority=INTERNAL_CA)
