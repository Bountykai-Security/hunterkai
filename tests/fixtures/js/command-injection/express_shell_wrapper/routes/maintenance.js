const express = require("express");
const { run } = require("../lib/shell");

const router = express.Router();
router.use(express.json());

router.post("/rotate-logs", (req, res) => {
  run("logrotate -f /etc/logrotate.d/app");
  res.json({ ok: true });
});

router.post("/compress", (req, res) => {
  run("gzip -k /var/log/app/" + req.body.name);
  res.json({ ok: true });
});

module.exports = router;
