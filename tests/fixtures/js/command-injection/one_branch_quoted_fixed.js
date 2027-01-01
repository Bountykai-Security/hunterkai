const { exec } = require("child_process");
const express = require("express");
const { quote } = require("shell-quote");

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/exports", (req, res) => {
  const folder = req.body.folder || "reports";
  let command;
  if (req.body.format === "zip") {
    command = "zip -qr /tmp/export.zip " + quote([folder]);
  } else {
    command = "tar czf /tmp/export.tgz " + quote([folder]);
  }
  exec(command, { cwd: "/srv/exports" }, (error) => res.json({ ok: !error }));
});

module.exports = app;
