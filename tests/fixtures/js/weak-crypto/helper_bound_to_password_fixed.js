const crypto = require("crypto");
const express = require("express");

const router = express.Router();

function randomText(size) {
  return crypto.randomBytes(size).toString("base64url").slice(0, size);
}

router.post("/invite", (req, res) => {
  const account = { email: req.body.email, password: randomText(12) };
  res.status(201).json({ email: account.email });
});

module.exports = router;
