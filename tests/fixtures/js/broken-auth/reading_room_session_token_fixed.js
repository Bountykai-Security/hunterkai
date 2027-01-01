const express = require("express");
const jwt = require("jsonwebtoken");

const router = express.Router();

router.get("/reading-room/enter", (req, res) => {
  req.session.readerToken = req.query.card;
  res.redirect("/reading-room");
});

router.get("/reading-room", (req, res) => {
  const reader = jwt.verify(req.session.readerToken, process.env.READER_KEY, { algorithms: ["HS256"] });
  res.json({ desk: reader.desk });
});

module.exports = router;
