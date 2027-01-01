from quillweb import App, Section, guards, lookup, visitor

from models import Book, Loan, Note

app = App()
desk = Section(base="/desk")


@app.expose("/books")
@guards.signed_in
def list_books():
    return {"books": []}


@app.expose("/books/<key>")
@guards.signed_in
def show_book(key):
    book = lookup(Book, key)
    return {"title": book.title}


@app.expose("/books/<key>/notes")
@guards.signed_in
def book_notes(key):
    notes = lookup(Note, key, owner=visitor)
    return {"notes": notes}


def return_book(key):
    loan = lookup(Loan, key, borrower=visitor)
    return {"returned": loan.id}


@desk.expose("/loans")
@guards.signed_in
@guards.clerk_only
def all_loans():
    return {"loans": []}


app.bind("/books/<key>/return", return_book)
app.attach("/", desk)
