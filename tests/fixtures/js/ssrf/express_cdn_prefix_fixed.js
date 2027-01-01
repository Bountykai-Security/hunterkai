const axios = require("axios");
const express = require("express");

const app = express();

app.get("/assets/meta", async (req, res) => {
  const response = await axios.head("https://cdn.example.com/" + String(req.query.path).replace(/^\/+/, ""), { timeout: 3000 });
  res.json({ size: response.headers["content-length"] || null });
});

module.exports = app;
