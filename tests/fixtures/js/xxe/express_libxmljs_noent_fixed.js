const express = require("express");
const libxmljs = require("libxmljs");

const app = express();
app.use(express.text({ type: "application/xml" }));

app.post("/orders/import", (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: false, nonet: true });
  const skus = doc.find("//item/@sku").map((attr) => attr.value());
  res.json({ skus });
});

module.exports = app;
