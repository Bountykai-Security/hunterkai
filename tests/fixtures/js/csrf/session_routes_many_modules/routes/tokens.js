const express = require("express");

const router = express.Router();

function revokeAll(req, res) {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.json({ revoked: true });
}

router.delete("/", revokeAll);

module.exports = router;
