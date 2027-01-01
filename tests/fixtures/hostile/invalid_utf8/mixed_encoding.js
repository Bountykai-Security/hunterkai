// Grüße aus Köln €þ
const express = require("express");

const app = express();
const LABEL = "café í € bar";

app.get("/greet", (req, res) => {
  res.send("<h1>" + LABEL + " " + req.query.name + "</h1>");
});

module.exports = app;
