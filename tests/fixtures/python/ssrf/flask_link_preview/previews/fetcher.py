import re

import requests

TITLE_RE = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def fetch_title(url):
    response = requests.get(url, timeout=5, allow_redirects=False)
    match = TITLE_RE.search(response.text)
    return match.group(1).strip() if match else ""
