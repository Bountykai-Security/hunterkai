const express = require("express");
const { decodeState } = require("../lib/codec");

const router = express.Router();
router.use(express.json());

router.post("/wizard/resume", (req, res) => {
  const state = decodeState(req.body.state);
  res.json({ step: state.step || 1 });
});

module.exports = router;
