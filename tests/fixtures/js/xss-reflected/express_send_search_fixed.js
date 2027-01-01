const escapeHtml = require("escape-html");
const express = require("express");

const app = express();

app.get("/search", (req, res) => {
  const term = req.query.q || "";
  res.send(`<h1>Results for ${escapeHtml(String(term))}</h1><p>No products matched.</p>`);
});

module.exports = app;
