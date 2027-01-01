from flask import Flask, make_response, request
from markupsafe import escape
from sqlalchemy import String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine("sqlite:///wiki.db")
app = Flask(__name__)


class Base(DeclarativeBase):
    pass


class Page(Base):
    __tablename__ = "pages"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(120))
    body: Mapped[str] = mapped_column(Text)


@app.post("/pages")
def create_page():
    with Session(engine) as session:
        session.add(Page(title=request.form["title"], body=request.form["body"]))
        session.commit()
    return {"ok": True}, 201


@app.get("/pages/<page_id>")
def show_page(page_id):
    with Session(engine) as session:
        page = session.get(Page, page_id)
        return make_response(f"<h1>{escape(page.title)}</h1>{escape(page.body)}")


@app.get("/pages/<page_id>/print")
def print_page(page_id):
    with Session(engine) as session:
        page = session.query(Page).get(page_id)
        return make_response(f"<article>{escape(page.body)}</article>")
