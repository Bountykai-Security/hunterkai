const { exec, execFile } = require("child_process");
const express = require("express");
const { labelAll } = require("./lib/labels");

const router = express.Router();

router.post("/hosts/tag", (req, res) => {
  const labels = labelAll(req.body.prefix, ["web", "db"]);
  execFile("logger", [labels[0]], () => res.json({ labels }));
});

router.get("/hosts/status", (req, res) => {
  const labels = labelAll("status", ["disk", "memory"]);
  exec(`logger ${labels[0]}`, () => res.json({ labels }));
});

module.exports = router;
