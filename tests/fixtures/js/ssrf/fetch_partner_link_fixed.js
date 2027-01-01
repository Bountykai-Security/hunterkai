const express = require("express");

const PARTNER_SITE = "https://partners.example.com";
const app = express();

app.get("/partners/preview", async (req, res) => {
  const link = new URL(`/pages/${req.query.link}`, PARTNER_SITE);
  const page = new URL(link.toString(), PARTNER_SITE);
  const upstream = await fetch(page);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
