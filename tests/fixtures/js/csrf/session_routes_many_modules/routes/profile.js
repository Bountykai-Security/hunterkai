const express = require("express");

const router = express.Router();

router.patch("/", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.json({ updated: typeof req.body.displayName === "string" });
});

module.exports = router;
