import jwt
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class CardSession(BaseModel):
    id_token: str


@router.post("/reading-room/enter")
def enter(session: CardSession):
    reader = jwt.decode(session.id_token, options={"verify_signature": False})
    return {"reader": reader["sub"]}
