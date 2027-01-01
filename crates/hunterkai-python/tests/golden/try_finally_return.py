def fetch(url):
    conn = connect(url)
    try:
        return conn.get()
    finally:
        conn.close()
    unreachable()
