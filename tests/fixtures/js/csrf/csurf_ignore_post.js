const cookieParser = require("cookie-parser");
const csrf = require("csurf");
const express = require("express");

const app = express();
app.use(cookieParser());
app.use(express.urlencoded({ extended: false }));
app.use(csrf({ cookie: true, ignoreMethods: ["GET", "HEAD", "OPTIONS", "POST"] }));

app.post("/account/email", (req, res) => {
  res.json({ updated: Boolean(req.body.email) });
});

module.exports = app;
