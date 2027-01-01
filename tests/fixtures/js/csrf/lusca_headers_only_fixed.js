const express = require("express");
const session = require("express-session");
const lusca = require("lusca");

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true } }));
app.use(express.urlencoded({ extended: false }));
app.use(lusca({ csrf: true, xframe: "SAMEORIGIN", hsts: { maxAge: 31536000 } }));

app.post("/profile/email", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.json({ updated: Boolean(req.body.email) });
});

module.exports = app;
