import os
import sqlite3

from fastapi import FastAPI, Header, HTTPException
from jose import JWTError, jwt

app = FastAPI()
TOKEN_KEY = os.environ["TOKEN_KEY"]


@app.get("/invoices")
def list_invoices(authorization: str = Header()):
    token = authorization.removeprefix("Bearer ")
    try:
        tenant = jwt.decode(token, TOKEN_KEY, algorithms=["HS256"])["tenant"]
    except JWTError as error:
        raise HTTPException(status_code=401) from error
    conn = sqlite3.connect("ledger.db")
    rows = conn.execute("SELECT id, total FROM invoices WHERE tenant = ?", (tenant,)).fetchall()
    conn.close()
    return [{"id": row[0], "total": row[1]} for row in rows]
