const express = require("express");

const CATALOG_ORIGIN = process.env.CATALOG_ORIGIN;
const app = express();

function itemPath(item) {
  return `/items/${item}`;
}

app.get("/catalog/:item", async (req, res) => {
  const upstream = await fetch(`${CATALOG_ORIGIN}${itemPath(req.params.item)}?full=1`);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
