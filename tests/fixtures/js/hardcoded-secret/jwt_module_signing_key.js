const express = require("express");
const jwt = require("jsonwebtoken");

const SIGNING_KEY = "copper-kettle-signing-9931";

const router = express.Router();

router.post("/session", (req, res) => {
  const token = jwt.sign({ sub: req.body.user }, SIGNING_KEY, { expiresIn: "1h" });
  res.json({ token });
});

module.exports = router;
