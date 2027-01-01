const express = require("express");

const app = express();

function chooseRegion(url, req) {
  if (req.query.region) url.hostname = `${req.query.region}.example.com`;
}

function search(url, req) {
  url.search = "?q=" + encodeURIComponent(req.query.q);
  chooseRegion(url, req);
  return fetch(url);
}

app.get("/search", async (req, res) => {
  const upstream = await search(new URL("https://eu.example.com/search"), req);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
