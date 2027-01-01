const { exec } = require("child_process");
const express = require("express");

const app = express();

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, () => res.end());
});

app.get("/broken", (req, res) => {
  const file = req.query.file;
  exec("cat " + file, () => res.end();
  if (
});

module.exports = app;
