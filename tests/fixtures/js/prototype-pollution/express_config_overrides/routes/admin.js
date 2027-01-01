const express = require("express");
const { applyOverride } = require("../lib/config");

const router = express.Router();
router.use(express.json());

router.post("/config/override", (req, res) => {
  res.json(applyOverride(req.body.section, req.body.key, req.body.value));
});

module.exports = router;
