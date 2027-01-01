const express = require("express");

const INVOICES = "https://billing.example.com/v2/invoices/";
const app = express();

class InvoiceClient {
  constructor(address) {
    this.address = address;
  }

  target() {
    return this.address;
  }
}

app.get("/invoices/:id", async (req, res) => {
  const address = new URL(INVOICES + req.params.id);
  const client = new InvoiceClient(address);
  if (req.query.region) {
    client.target().hostname = `${req.query.region}.example.com`;
  }
  const invoice = await fetch(address);
  res.status(invoice.status).send(await invoice.text());
});

module.exports = app;
