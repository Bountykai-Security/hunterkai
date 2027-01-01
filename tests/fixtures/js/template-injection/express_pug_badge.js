const express = require("express");
const pug = require("pug");

const app = express();

app.get("/badges/preview", (req, res) => {
  const render = pug.compile("span.badge " + (req.query.label || "member"));
  res.json({ html: render() });
});

module.exports = app;
