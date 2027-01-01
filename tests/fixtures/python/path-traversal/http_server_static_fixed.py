import os
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlparse

PUBLIC_DIR = "/srv/www"


class StaticHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        relative = os.path.basename(unquote(urlparse(self.path).path))
        try:
            handle = open(os.path.join(PUBLIC_DIR, relative), "rb")
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        with handle:
            shutil.copyfileobj(handle, self.wfile)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), StaticHandler).serve_forever()
