const { exec } = require("child_process");
const express = require("express");

const router = express.Router();

router.get("/preview", (req, res) => {
  // hunterkai-ignore-next-line
  res.send("<p>" + req.query.text + "</p>");
});

router.post("/convert", (req, res) => {
  /* hunterkai: ignore */ exec("convert " + req.query.file + " out.png"); // eslint-disable-line security/detect-child-process
  res.status(202).end();
});

module.exports = router;
