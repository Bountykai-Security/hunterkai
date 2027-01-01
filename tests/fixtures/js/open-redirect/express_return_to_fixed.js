const express = require("express");

const app = express();

app.get("/login/complete", (req, res) => {
  let returnTo = req.query.returnTo || "/account";
  if (typeof returnTo !== "string" || !returnTo.startsWith("/") || returnTo.startsWith("//") || returnTo.startsWith("/\\")) {
    returnTo = "/account";
  }
  res.redirect(returnTo);
});

module.exports = app;
