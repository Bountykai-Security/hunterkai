const express = require("express");
const { readUserFile } = require("../services/storage");

const router = express.Router();

router.get("/files", async (req, res) => {
  const content = await readUserFile(req.query.name);
  res.json({ length: content.length });
});

module.exports = router;
