const express = require("express");

const router = express.Router();

router.delete("/:id", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.status(204).end();
});

module.exports = router;
