const path = require("path");
const express = require("express");

const app = express();
const UPLOADS = path.join(__dirname, "uploads");

app.get("/files/:name", (req, res) => {
  res.sendFile(req.params.name, { root: UPLOADS });
});

module.exports = app;
