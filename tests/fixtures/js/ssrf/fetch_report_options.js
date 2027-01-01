const express = require("express");
const _ = require("lodash");

const app = express();
app.use(express.json());

app.post("/reports/export", async (req, res) => {
  const { filters, options } = req.body;
  const target = new URL("https://reports.example.com/export");
  target.search = new URLSearchParams(filters);
  _.assign(target, options);
  const upstream = await fetch(target);
  res.status(upstream.status).send(await upstream.text());
});

module.exports = app;
