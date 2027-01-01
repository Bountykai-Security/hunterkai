const express = require("express");

const app = express();

app.get("/continue", (req, res) => {
  const link = new URL("https://www.example.com");
  link.pathname = req.query.to;
  res.redirect(link.toString());
});

module.exports = app;
