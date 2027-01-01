import urllib3

http = urllib3.PoolManager(cert_reqs="CERT_NONE")


def download_report(url: str) -> bytes:
    response = http.request("GET", url, timeout=10.0)
    return response.data
