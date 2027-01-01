import json
import ssl
import urllib.request


def open_context():
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def load_forecast(url: str) -> dict:
    with urllib.request.urlopen(url, context=open_context(), timeout=5) as response:
        return json.load(response)
