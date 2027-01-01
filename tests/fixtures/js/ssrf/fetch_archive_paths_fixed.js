const express = require("express");

const ARCHIVE = "https://archive.example.com";
const paths = process.env.YEARLY ? { item: () => "/yearly/" } : { item: () => "/all/" };
const app = express();

app.get("/archive/:id", async (req, res) => {
  const upstream = await fetch(ARCHIVE + paths.item() + req.params.id);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;
