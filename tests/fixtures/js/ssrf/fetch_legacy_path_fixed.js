const express = require("express");

const API = "https://api.example.com";
const app = express();

const legacyPaths = { item: (id) => id };
const paths = { ...legacyPaths, item: (id) => `/items/${id}` };

app.get("/items/:id", async (req, res) => {
  const upstream = await fetch(API + paths.item(req.params.id));
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
