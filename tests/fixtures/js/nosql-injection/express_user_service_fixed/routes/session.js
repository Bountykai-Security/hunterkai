const express = require("express");
const { findByCredentials } = require("../services/users");

const router = express.Router();
router.use(express.json());

router.post("/api-login", async (req, res) => {
  const user = await findByCredentials(req.body.username, req.body.apiKey);
  if (!user) {
    return res.status(401).json({ error: "unauthorized" });
  }
  res.json({ id: user._id });
});

module.exports = router;
