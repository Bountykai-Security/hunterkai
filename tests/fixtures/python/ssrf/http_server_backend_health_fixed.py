import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlparse


class HealthProxyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        params = parse_qs(urlparse(self.path).query)
        backend = params.get("backend", ["localhost"])[0]
        conn = http.client.HTTPConnection("health.internal.example", 8080, timeout=5)
        conn.request("GET", "/health/" + quote(backend, safe=""))
        healthy = conn.getresponse().status == 200
        self.send_response(200 if healthy else 502)
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8081), HealthProxyHandler).serve_forever()
