import requests

BILLING_API = "https://billing.internal.example/api/v2"


def fetch_invoice(invoice_id: str) -> dict:
    response = requests.get(f"{BILLING_API}/invoices/{invoice_id}", timeout=10, verify=False)
    response.raise_for_status()
    return response.json()
