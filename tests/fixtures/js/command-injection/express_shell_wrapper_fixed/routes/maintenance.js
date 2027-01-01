const { execFileSync } = require("child_process");
const path = require("path");
const express = require("express");
const { run } = require("../lib/shell");

const router = express.Router();
router.use(express.json());

router.post("/rotate-logs", (req, res) => {
  run("logrotate -f /etc/logrotate.d/app");
  res.json({ ok: true });
});

router.post("/compress", (req, res) => {
  execFileSync("gzip", ["-k", path.join("/var/log/app", path.basename(String(req.body.name)))], { timeout: 30000 });
  res.json({ ok: true });
});

module.exports = router;
