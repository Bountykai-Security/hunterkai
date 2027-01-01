import express from "express";
import Handlebars from "handlebars";

const app = express();
app.use(express.json());

app.post("/invoices/render", (req, res) => {
  const template = Handlebars.compile(req.body.layout);
  res.json({ html: template({ invoiceNumber: 42, total: "19.99" }) });
});

export default app;
