import os

import requests
from flask import Flask, request

INVOICES = "https://invoices.example.com"
app = Flask(__name__)


class InvoiceClient:
    def path(self, number):
        return "/invoices/" + number


def plain_path(number):
    return number


client = InvoiceClient()
if os.environ.get("PLAIN_INVOICE_NUMBERS"):
    setattr(client, "label", plain_path)


@app.route("/invoice")
def invoice():
    return requests.get(INVOICES + client.path(request.args["number"]), timeout=5).text
