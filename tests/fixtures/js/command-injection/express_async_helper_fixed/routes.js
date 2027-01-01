const { exec, execFile } = require("child_process");
const crypto = require("crypto");
const express = require("express");
const { promisify } = require("util");
const { callAsync } = require("./lib/async");

const run = promisify(execFile);
const router = express.Router();
router.use(express.json());

router.get("/host/uptime", async (req, res) => {
  const { stdout } = await callAsync(exec, "uptime");
  res.json({ uptime: stdout });
});

router.get("/host/disk", async (req, res) => {
  const { stdout } = await run("df", ["-h", "--", req.query.mount]);
  res.json({ disk: stdout });
});

router.post("/backup-keys", async (req, res) => {
  const key = await callAsync(crypto.scrypt, req.body.passphrase, crypto.randomBytes(16), 32);
  res.status(201).json({ fingerprint: key.toString("hex", 0, 8) });
});

module.exports = router;
