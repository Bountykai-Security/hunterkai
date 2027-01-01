const express = require("express");
const { renderSearchPage } = require("../views/renderers");

const router = express.Router();
const CATALOG = ["desk lamp", "trail shoes", "tent"];

router.get("/search", (req, res) => {
  const term = String(req.query.term || "");
  const results = CATALOG.filter((item) => item.includes(term));
  res.send(renderSearchPage(term, results));
});

module.exports = router;
