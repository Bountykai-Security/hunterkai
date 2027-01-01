const { execFile } = require("child_process");
const express = require("express");

const app = express();

app.get("/diagnostics/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  execFile("ping", ["-c", "1", "--", String(host)], { timeout: 10000 }, (error, stdout) => {
    res.json({ ok: !error, output: stdout });
  });
});

module.exports = app;
