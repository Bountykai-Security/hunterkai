import html

from fastapi import Depends, FastAPI, Form
from fastapi.responses import HTMLResponse
from sqlalchemy import String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine("sqlite:///notes.db")
app = FastAPI()


class Base(DeclarativeBase):
    pass


class Note(Base):
    __tablename__ = "notes"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(120))
    body: Mapped[str] = mapped_column(Text)


def get_session():
    with Session(engine) as session:
        yield session


@app.post("/notes")
def create_note(title: str = Form(), body: str = Form(), session: Session = Depends(get_session)):
    session.add(Note(title=title, body=body))
    session.commit()
    return {"ok": True}


@app.get("/notes", response_class=HTMLResponse)
def list_notes(session: Session = Depends(get_session)):
    notes = session.scalars(select(Note).order_by(Note.id.desc())).all()
    return HTMLResponse("".join(f"<h2>{html.escape(n.title)}</h2><div>{html.escape(n.body)}</div>" for n in notes))
