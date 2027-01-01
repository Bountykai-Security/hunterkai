from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlparse


class LegacyRedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        params = parse_qs(urlparse(self.path).query)
        destination = params.get("to", ["/"])[0]
        self.send_response(302)
        self.send_header("Location", "/welcome?to=" + quote(destination, safe=""))
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8082), LegacyRedirectHandler).serve_forever()
