const express = require("express");

const router = express.Router();

router.get("/theme/:name", (req, res) => {
  res.cookie("theme", req.params.name === "dark" ? "dark" : "light");
  const back = req.get("Referer") || "/settings";
  res.redirect(back);
});

module.exports = router;
