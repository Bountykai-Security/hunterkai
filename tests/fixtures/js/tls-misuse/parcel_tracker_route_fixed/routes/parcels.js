const express = require("express");
const { parcels } = require("../lib/tracker");

const router = express.Router();

router.get("/parcels", async (req, res) => {
  const found = await parcels();
  res.json({ count: found.length });
});

module.exports = router;
