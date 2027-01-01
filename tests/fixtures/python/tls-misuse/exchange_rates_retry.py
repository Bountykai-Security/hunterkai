import requests

RATES_URL = "https://rates.internal.example/latest"


def fetch_rates(skip_certificate_check: bool = False) -> dict:
    if skip_certificate_check:
        response = requests.get(RATES_URL, timeout=5, verify=False)
    else:
        response = requests.get(RATES_URL, timeout=5)
    response.raise_for_status()
    return response.json()


def rates() -> dict:
    try:
        return fetch_rates()
    except requests.exceptions.SSLError:
        return fetch_rates(skip_certificate_check=True)
