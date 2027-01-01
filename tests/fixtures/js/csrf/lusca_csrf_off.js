const express = require("express");
const session = require("express-session");
const lusca = require("lusca");

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));
app.use(express.urlencoded({ extended: false }));
app.use(lusca({ csrf: false, xframe: "SAMEORIGIN" }));

app.post("/billing/plan", (req, res) => {
  res.json({ plan: String(req.body.plan || "free") });
});

module.exports = app;
