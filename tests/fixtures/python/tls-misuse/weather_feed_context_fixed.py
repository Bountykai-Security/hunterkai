import json
import ssl
import urllib.request


def open_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def load_forecast(url: str) -> dict:
    with urllib.request.urlopen(url, context=open_context(), timeout=5) as response:
        return json.load(response)
