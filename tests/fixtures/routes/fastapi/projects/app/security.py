from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from app.store import users

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


def get_current_user(token: str = Depends(oauth2_scheme)):
    user = users.get(token)
    if user is None:
        raise HTTPException(status_code=401)
    return user


def require_admin(user=Depends(get_current_user)):
    if not user.get("admin"):
        raise HTTPException(status_code=403)
    return user
