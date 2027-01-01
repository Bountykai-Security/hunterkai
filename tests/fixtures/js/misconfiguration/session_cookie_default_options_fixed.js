const crypto = require("crypto");
const express = require("express");

const app = express();

app.post("/sign-in", (req, res) => {
  const sessionToken = crypto.randomBytes(32).toString("hex");
  res.cookie("session_token", sessionToken, { maxAge: 86400000, sameSite: "lax", secure: true, httpOnly: true });
  res.status(204).end();
});

module.exports = app;
