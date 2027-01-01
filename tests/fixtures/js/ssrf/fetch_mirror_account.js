const express = require("express");

const app = express();

app.get("/mirror/index", async (req, res) => {
  const upstream = await fetch(`https://${req.query.account}:readonly@mirror.internal.example/index.json`);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
