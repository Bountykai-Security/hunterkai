const { exec } = require("child_process");
const express = require("express");

const app = express();

app.get("/diagnostics/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  exec(`ping -c 1 ${host}`, { timeout: 10000 }, (error, stdout) => {
    res.json({ ok: !error, output: stdout });
  });
});

module.exports = app;
