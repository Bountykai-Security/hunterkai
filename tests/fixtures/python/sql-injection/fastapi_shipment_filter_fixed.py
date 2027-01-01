import uuid
from enum import StrEnum

from fastapi import Depends, FastAPI
from pydantic import BaseModel
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

engine = create_engine("sqlite:///./depot.db")
SessionLocal = sessionmaker(bind=engine)
app = FastAPI()


class Carrier(StrEnum):
    RAIL = "rail"
    ROAD = "road"


class ShipmentFilter(BaseModel):
    depot: uuid.UUID
    carrier: Carrier


def get_session():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@app.post("/shipments/search")
def search_shipments(criteria: ShipmentFilter, db: Session = Depends(get_session)):
    where = f"depot_id = '{criteria.depot}' AND carrier = '{criteria.carrier}'"
    rows = db.execute(text(f"SELECT id, status FROM shipments WHERE {where}"))
    return [dict(row._mapping) for row in rows]
