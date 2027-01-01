const express = require("express");
const pug = require("pug");

const app = express();
const renderBadge = pug.compile("span.badge= label");

app.get("/badges/preview", (req, res) => {
  res.json({ html: renderBadge({ label: req.query.label || "member" }) });
});

module.exports = app;
