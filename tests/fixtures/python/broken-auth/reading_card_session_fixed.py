import os

import jwt
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()

CARD_KEY = os.environ["CARD_KEY"]


class CardSession(BaseModel):
    id_token: str


@router.post("/reading-room/enter")
def enter(session: CardSession):
    reader = jwt.decode(session.id_token, CARD_KEY, algorithms=["RS256"])
    return {"reader": reader["sub"]}
