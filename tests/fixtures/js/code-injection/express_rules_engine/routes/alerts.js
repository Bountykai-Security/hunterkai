const express = require("express");
const { evaluateCondition } = require("../engine/evaluate");

const router = express.Router();
router.use(express.json());

router.post("/alerts/test", (req, res) => {
  const metrics = { cpu: 0.42, memory: 0.73 };
  res.json({ fired: Boolean(evaluateCondition(req.body.condition, metrics)) });
});

module.exports = router;
