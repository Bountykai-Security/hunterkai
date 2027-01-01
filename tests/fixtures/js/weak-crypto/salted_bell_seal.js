const crypto = require("crypto");
const express = require("express");
const { silence } = require("./belfry");

const router = express.Router();

router.delete("/bells/:bell/:seal", (req, res) => {
  const { bell, seal } = req.params;
  const mark = crypto.createHash("sha1");
  mark.update(`${process.env.APP_SECRET}|${bell}`);
  if (mark.digest("hex") === seal) {
    silence(bell);
    res.sendStatus(204);
  } else {
    res.sendStatus(404);
  }
});

module.exports = router;
