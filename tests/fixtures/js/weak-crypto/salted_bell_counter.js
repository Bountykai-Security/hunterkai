const crypto = require("crypto");
const express = require("express");
const { bellLimiter, ring } = require("./belfry");

const router = express.Router();

router.put("/bells/:bell", (req, res, next) => {
  const mark = crypto.createHash("sha1");
  mark.update(`${process.env.APP_SECRET}|${req.params.bell}`);
  bellLimiter.consume(mark.digest("hex")).then(() => {
    ring(req.params.bell);
    res.sendStatus(202);
  }, next);
});

module.exports = router;
