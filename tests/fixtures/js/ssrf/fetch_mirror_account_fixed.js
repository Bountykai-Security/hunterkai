const express = require("express");

const app = express();

app.get("/mirror/index", async (req, res) => {
  const index = new URL("https://mirror.internal.example/index.json");
  index.search = "?account=" + req.query.account;
  const upstream = await fetch(index);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
