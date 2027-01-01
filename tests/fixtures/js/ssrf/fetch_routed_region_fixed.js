const express = require("express");

const app = express();

app.get("/parts/:id", async (req, res) => {
  const url = new URL(`https://parts.example.com/parts/${req.params.id}`);
  console.log("fetching", url, req.query.region);
  const upstream = await fetch(url);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
