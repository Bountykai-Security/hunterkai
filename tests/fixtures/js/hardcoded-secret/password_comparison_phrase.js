const express = require("express");

const router = express.Router();

router.post("/support/login", (req, res) => {
  if (req.body.user === "support" && req.body.password === "Night Shift Harbor 42") {
    return res.json({ role: "support" });
  }
  res.status(401).end();
});

module.exports = router;
