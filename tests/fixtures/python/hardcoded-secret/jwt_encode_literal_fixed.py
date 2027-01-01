import datetime
import os

import jwt


def issue_access_token(user_id: int) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {"sub": str(user_id), "iat": now, "exp": now + datetime.timedelta(minutes=15)}
    return jwt.encode(claims, os.environ["JWT_SIGNING_KEY"], algorithm="HS256")
