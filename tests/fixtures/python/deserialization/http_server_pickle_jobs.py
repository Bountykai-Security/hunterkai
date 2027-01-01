import pickle
from http.server import BaseHTTPRequestHandler, HTTPServer


class JobHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        job = pickle.loads(body)
        accepted = isinstance(job, dict) and "task" in job
        self.send_response(202 if accepted else 400)
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8090), JobHandler).serve_forever()
