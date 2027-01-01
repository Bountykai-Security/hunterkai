const express = require("express");
const { applyProfileChanges } = require("../services/accounts");

const router = express.Router();
router.use(express.json());

router.patch("/me", async (req, res) => {
  const account = await applyProfileChanges(req.user.id, req.body);
  res.json({ id: account.id });
});

module.exports = router;
