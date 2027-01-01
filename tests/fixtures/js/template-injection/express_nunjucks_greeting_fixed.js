const express = require("express");
const nunjucks = require("nunjucks");

const app = express();

app.get("/greeting", (req, res) => {
  const name = req.query.name || "guest";
  const text = nunjucks.renderString("Hello {{ name }}, welcome back!", { name });
  res.json({ text });
});

module.exports = app;
