const express = require("express");
const { memberOf } = require("./members");
const { bookings } = require("./bookings");

const router = express.Router();

router.get("/bookings", async (req, res) => {
  const [, token] = (req.headers.authorization || "").split(" ");
  res.json(await bookings.of(memberOf(token)));
});

module.exports = router;
