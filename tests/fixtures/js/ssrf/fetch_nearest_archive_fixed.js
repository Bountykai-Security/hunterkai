const express = require("express");

const app = express();

const ARCHIVE = "https://archive.internal.example/files/";

function useNearest(url, req) {
  if (req.query.region) url.searchParams.set("region", req.query.region);
}

app.get("/files/:name", async (req, res) => {
  const file = new URL(ARCHIVE + req.params.name);
  useNearest(file, req);
  const upstream = await fetch(file);
  res.status(upstream.status).send(await upstream.text());
});

module.exports = app;
