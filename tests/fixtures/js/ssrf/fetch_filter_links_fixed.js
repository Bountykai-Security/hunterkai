const express = require("express");

const app = express();

app.get("/reports", async (req, res) => {
  let url = "https://reports.internal.example/list?sort=asc";
  for (const part of [].concat(req.query.part)) {
    url += `&part=${part}`;
  }
  const upstream = await fetch(url);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
