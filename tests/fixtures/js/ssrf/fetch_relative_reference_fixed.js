const express = require("express");

const API_BASE = "https://catalog.internal.example/api/";
const app = express();

app.get("/catalog/items/:id", async (req, res) => {
  const upstream = await fetch(new URL("v1/items/" + encodeURIComponent(req.params.id), API_BASE));
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
