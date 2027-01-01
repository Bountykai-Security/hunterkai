const express = require("express");

const app = express();

app.get("/go", (req, res) => {
  res.redirect("/profiles\\" + req.query.name);
});

module.exports = app;
