import sqlite3
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server


def application(environ, start_response):
    params = parse_qs(environ.get("QUERY_STRING", ""))
    username = params.get("user", [""])[0]
    conn = sqlite3.connect("members.db")
    row = conn.execute("SELECT display_name, joined FROM members WHERE username = '" + username + "'").fetchone()
    conn.close()
    body = (row[0] if row else "unknown member").encode("utf-8")
    start_response("200 OK", [("Content-Type", "text/plain; charset=utf-8")])
    return [body]


if __name__ == "__main__":
    with make_server("127.0.0.1", 8000, application) as server:
        server.serve_forever()
