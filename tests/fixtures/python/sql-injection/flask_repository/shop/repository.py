import sqlite3

DB_PATH = "customers.db"


def _connect():
    return sqlite3.connect(DB_PATH)


def find_customer_by_email(email):
    conn = _connect()
    try:
        row = conn.execute("SELECT id, name, email FROM customers WHERE email = '%s'" % email).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return {"id": row[0], "name": row[1], "email": row[2]}
