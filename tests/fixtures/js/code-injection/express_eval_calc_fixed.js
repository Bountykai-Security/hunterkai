const express = require("express");

const app = express();

const OPERATIONS = {
  "+": (a, b) => a + b,
  "-": (a, b) => a - b,
  "*": (a, b) => a * b,
  "/": (a, b) => a / b,
};

app.get("/calc", (req, res) => {
  const [left, op, right] = String(req.query.expr || "0 + 0").split(" ");
  const operation = OPERATIONS[op];
  if (!operation) {
    return res.status(400).json({ error: "unsupported operator" });
  }
  res.json({ value: operation(Number(left), Number(right)) });
});

module.exports = app;
