const express = require("express");

const router = express.Router();

router.post("/:id/members", (req, res) => {
  const userId = req.session.userId;
  if (!userId) {
    return res.status(401).end();
  }
  res.status(201).json({ team: Number(req.params.id), invited: Boolean(req.body.email) });
});

module.exports = router;
