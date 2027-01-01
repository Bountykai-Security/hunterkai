const express = require("express");
const { renderSubject } = require("../mail/render");

const router = express.Router();
router.use(express.json());

router.post("/notifications/test", (req, res) => {
  res.json({ subject: renderSubject({ name: String(req.body.name || "there") }) });
});

module.exports = router;
