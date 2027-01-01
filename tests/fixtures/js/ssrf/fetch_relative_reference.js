const express = require("express");

const API_BASE = "https://catalog.internal.example/api/";
const app = express();

app.get("/catalog/proxy", async (req, res) => {
  const upstream = await fetch(new URL(req.query.target, API_BASE));
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
