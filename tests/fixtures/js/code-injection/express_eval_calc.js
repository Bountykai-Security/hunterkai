const express = require("express");

const app = express();

app.get("/calc", (req, res) => {
  const expression = String(req.query.expr || "0");
  const value = eval(expression);
  res.json({ expression, value });
});

module.exports = app;
