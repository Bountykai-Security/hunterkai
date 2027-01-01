const express = require("express");

const app = express();

function catalogOrigin(preview) {
  return preview ? "https://preview.example.com" : "https://catalog.example.com";
}

app.get("/catalog/item", async (req, res) => {
  const origin = catalogOrigin(process.env.PREVIEW);
  const upstream = await fetch(`${origin}/${req.query.item}`);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
