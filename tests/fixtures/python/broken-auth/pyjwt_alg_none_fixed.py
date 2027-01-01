import os

import jwt
from fastapi import Depends, FastAPI, Form, HTTPException

app = FastAPI()
SECRET = os.environ["JWT_SECRET"]


def signed_in_user(username: str = Form(...), password: str = Form(...)):
    if not check_login(username, password):
        raise HTTPException(status_code=401)
    return username


@app.post("/api/session")
async def open_session(user: str = Depends(signed_in_user)):
    return {"token": jwt.encode({"sub": user}, SECRET, algorithm="HS256")}
