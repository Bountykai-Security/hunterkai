const axios = require("axios");
const express = require("express");

const app = express();

app.get("/avatar/proxy", async (req, res) => {
  const response = await axios.get(`https://avatars.example.com/u/${encodeURIComponent(String(req.query.user))}`, { responseType: "arraybuffer", timeout: 5000 });
  res.json({ bytes: response.data.length });
});

module.exports = app;
