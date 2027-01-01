const { exec } = require("child_process");
const express = require("express");

const router = express.Router();

router.post("/status", (req, res) => {
  exec("systemctl status " + req.body.service, (error, stdout) => {
    res.json({ output: stdout });
  });
});

module.exports = router;
