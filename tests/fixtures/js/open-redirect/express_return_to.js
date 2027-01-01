const express = require("express");

const app = express();

app.get("/login/complete", (req, res) => {
  const returnTo = req.query.returnTo || "/account";
  res.redirect(returnTo);
});

module.exports = app;
