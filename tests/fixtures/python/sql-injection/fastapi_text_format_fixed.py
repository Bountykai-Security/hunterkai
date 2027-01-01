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
    statement = text("SELECT id, total FROM orders WHERE customer_id = :customer_id AND status = :status")
    result = db.execute(statement, {"customer_id": customer_id, "status": status})
    return [dict(row._mapping) for row in result]
