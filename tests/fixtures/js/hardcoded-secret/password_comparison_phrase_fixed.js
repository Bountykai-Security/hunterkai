const crypto = require("crypto");
const express = require("express");

const router = express.Router();

router.post("/support/login", (req, res) => {
  const expected = Buffer.from(process.env.SUPPORT_PASSWORD_DIGEST, "hex");
  const given = crypto.scryptSync(String(req.body.password), process.env.SUPPORT_SALT, expected.length);
  if (req.body.user === "support" && crypto.timingSafeEqual(given, expected)) {
    return res.json({ role: "support" });
  }
  res.status(401).end();
});

module.exports = router;
