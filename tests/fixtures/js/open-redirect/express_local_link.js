const express = require("express");

const app = express();

app.get("/continue", (req, res) => {
  const link = new URL(req.query.to, "https://www.example.com");
  res.redirect(link.pathname);
});

module.exports = app;
