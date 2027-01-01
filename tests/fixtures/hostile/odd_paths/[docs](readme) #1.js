const { exec } = require("child_process");
const express = require("express");

const app = express();

app.post("/run", (req, res) => {
  exec("echo " + req.query.msg, () => res.end());
});

module.exports = app;
