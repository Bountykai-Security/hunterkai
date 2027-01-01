const express = require("express");

const API_BASE = "https://catalog.internal.example/api/";
const app = express();

app.get("/catalog/regional", async (req, res) => {
  const { item, region } = req.query;
  const target = new URL("v1/items/" + item, API_BASE);
  target.searchParams.set("region", region);
  const upstream = await fetch(target);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
