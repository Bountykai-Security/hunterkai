const express = require("express");

const app = express();
const MEDIA = "https://media.example.com/";

app.get("/media", async (req, res) => {
  const reference = ` /files/${req.query.file}`;
  const upstream = await fetch(new URL(reference, MEDIA));
  res.status(upstream.status).send(Buffer.from(await upstream.arrayBuffer()));
});

module.exports = app;
