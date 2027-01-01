import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs


class BackupHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        name = form.get("name", ["nightly"])[0]
        status = subprocess.call(["tar", "czf", "/var/backups/" + os.path.basename(name) + ".tgz", "/srv/data"])
        self.send_response(200 if status == 0 else 500)
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), BackupHandler).serve_forever()
