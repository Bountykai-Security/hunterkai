const express = require("express");
const { renderSubject } = require("../mail/render");

const router = express.Router();
router.use(express.json());

router.post("/notifications/test", (req, res) => {
  res.json({ subject: renderSubject(req.body.subject, { name: "Test User" }) });
});

module.exports = router;
