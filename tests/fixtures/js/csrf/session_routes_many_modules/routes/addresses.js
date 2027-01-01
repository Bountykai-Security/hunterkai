const express = require("express");

const router = express.Router();

router.post("/", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.status(201).json({ saved: Boolean(req.body.street) });
});

module.exports = router;
