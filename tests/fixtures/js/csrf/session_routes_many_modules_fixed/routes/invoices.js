const express = require("express");

const router = express.Router();

router.put("/:id", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.json({ id: Number(req.params.id), paid: req.body.paid === true });
});

module.exports = router;
