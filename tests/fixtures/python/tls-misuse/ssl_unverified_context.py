import json
import ssl
import urllib.request


def load_feature_flags(url: str) -> dict:
    context = ssl._create_unverified_context()
    with urllib.request.urlopen(url, context=context, timeout=5) as response:
        return json.load(response)
