const crypto = require("crypto");
const express = require("express");
const { findAccount } = require("./accounts");

const router = express.Router();

router.post("/sign-in", async (req, res) => {
  const account = await findAccount(req.body.login);
  if (!account) {
    return res.status(401).end();
  }
  const [saltHex, keyHex] = account.password.split(":");
  const key = crypto.scryptSync(String(req.body.pass), Buffer.from(saltHex, "hex"), 64);
  if (!crypto.timingSafeEqual(key, Buffer.from(keyHex, "hex"))) {
    return res.status(401).end();
  }
  res.status(204).end();
});

module.exports = router;
