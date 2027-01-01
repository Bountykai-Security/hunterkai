from flask import Flask, redirect, request, session, url_for

CURRENCIES = {"eur": "EUR", "usd": "USD"}

app = Flask(__name__)
app.config.from_prefixed_env()


@app.route("/catalogue")
def catalogue():
    return {"currency": session.get("currency", "EUR")}


@app.route("/currency/<code>")
def choose_currency(code):
    session["currency"] = CURRENCIES.get(code, "EUR")
    back = request.headers.get("Referer") or url_for("catalogue")
    return redirect(back)
