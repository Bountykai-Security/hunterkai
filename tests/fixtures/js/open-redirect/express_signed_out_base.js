const express = require("express");

const app = express();

app.get("/signed-out", (req, res) => {
  const site = req.query.site || "https://www.example.com";
  res.redirect(new URL("/welcome", site).toString());
});

module.exports = app;
