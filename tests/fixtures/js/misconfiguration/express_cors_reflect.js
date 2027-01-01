const cors = require("cors");
const express = require("express");

const app = express();
app.use(cors({ origin: true, credentials: true }));

app.get("/api/me", (req, res) => {
  res.json({ user: "current" });
});

module.exports = app;
