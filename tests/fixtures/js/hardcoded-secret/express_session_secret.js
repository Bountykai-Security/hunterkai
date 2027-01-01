const express = require("express");
const session = require("express-session");

const app = express();
app.use(session({ secret: "example-session-secret-9f8e7d6c", resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));

app.get("/visits", (req, res) => {
  req.session.visits = (req.session.visits || 0) + 1;
  res.json({ visits: req.session.visits });
});

module.exports = app;
