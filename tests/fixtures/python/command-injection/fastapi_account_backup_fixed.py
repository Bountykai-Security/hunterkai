import subprocess

from fastapi import FastAPI
from sqlalchemy import String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine("postgresql+psycopg://app@db/accounts")
app = FastAPI()


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True)


@app.post("/accounts/{slug}/backup")
def backup_account(slug: str):
    with Session(engine) as session:
        account = session.scalars(select(Account).where(Account.slug == slug).limit(1)).first()
    if account is None:
        return {"queued": False}
    subprocess.run(f"account-backup --id {account.id}", shell=True, check=True)
    return {"queued": True, "account": account.id}
