const express = require("express");
const { parseCatalog } = require("../importers/catalog");

const router = express.Router();
router.use(express.text({ type: "application/xml" }));

router.post("/catalog/import", (req, res) => {
  res.json({ imported: parseCatalog(req.body).length });
});

module.exports = router;
