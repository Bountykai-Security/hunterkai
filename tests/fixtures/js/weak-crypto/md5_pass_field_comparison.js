const crypto = require("crypto");
const express = require("express");
const { findAccount } = require("./accounts");

const router = express.Router();

router.post("/sign-in", async (req, res) => {
  const account = await findAccount(req.body.login);
  const hash = crypto.createHash("md5").update(String(req.body.pass)).digest("hex");
  if (!account || hash !== account.password) {
    return res.status(401).end();
  }
  res.status(204).end();
});

module.exports = router;
