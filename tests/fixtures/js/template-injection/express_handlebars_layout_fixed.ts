import express from "express";
import Handlebars from "handlebars";

const app = express();
app.use(express.json());

const INVOICE_LAYOUT = Handlebars.compile("<h1>Invoice {{invoiceNumber}}</h1><p>{{note}}</p>");

app.post("/invoices/render", (req, res) => {
  res.json({ html: INVOICE_LAYOUT({ invoiceNumber: 42, note: req.body.note }) });
});

export default app;
