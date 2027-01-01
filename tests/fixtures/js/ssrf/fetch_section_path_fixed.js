const express = require("express");

const CATALOG_ORIGIN = "https://catalog.example.com";
const app = express();

function sectionPath(section) {
  if (section === "items") {
    return "/items/";
  }
  return "/sections/";
}

app.get("/catalog/:section/:id", async (req, res) => {
  const path = sectionPath(req.params.section);
  const upstream = await fetch(`${CATALOG_ORIGIN}${path}${req.params.id}`);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
