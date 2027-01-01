const express = require("express");

const router = express.Router();

function randomText(size) {
  let out = "";
  while (out.length < size) out += Math.random().toString(36).slice(2);
  return out;
}

router.post("/invite", (req, res) => {
  const account = { email: req.body.email, password: randomText(12) };
  res.status(201).json({ email: account.email });
});

module.exports = router;
