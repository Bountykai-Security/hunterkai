const { exec } = require("child_process");
const express = require("express");
const { withRetry } = require("./lib/retry");

const router = express.Router();

router.get("/dns/lookup", async (req, res) => {
  const host = await withRetry(async () => req.query.host);
  exec(`nslookup ${host}`, () => res.sendStatus(204));
});

router.get("/dns/self", async (req, res) => {
  const host = await withRetry(async () => "localhost");
  exec(`nslookup ${host}`, () => res.sendStatus(204));
});

module.exports = router;
