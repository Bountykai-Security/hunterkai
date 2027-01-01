from fastapi import Depends, FastAPI
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

engine = create_engine("sqlite:///./shop.db")
SessionLocal = sessionmaker(bind=engine)
app = FastAPI()


def get_session():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@app.get("/customers/{customer_id}/orders")
async def list_orders(customer_id: str, status: str = "open", db: Session = Depends(get_session)):
    statement = "SELECT id, total FROM orders WHERE customer_id = '{}' AND status = '{}'".format(customer_id, status)
    result = db.execute(text(statement))
    return [dict(row._mapping) for row in result]
