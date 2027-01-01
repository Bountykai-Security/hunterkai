const { spawn } = require("child_process");
const express = require("express");

const app = express();
app.use(express.json());

app.post("/jobs/cleanup", (req, res) => {
  const pattern = req.body.pattern;
  const child = spawn("find", ["/srv/tmp", "-name", String(pattern), "-delete"]);
  child.on("close", (code) => res.json({ ok: code === 0 }));
});

module.exports = app;
