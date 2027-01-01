const cookieSession = require("cookie-session");
const express = require("express");

const app = express();
app.use(cookieSession({ name: "session", keys: [process.env.SESSION_KEY], secure: true, httpOnly: true, sameSite: "strict" }));
app.use(express.urlencoded({ extended: false }));

app.post("/transfers", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  res.json({ queued: true, amount: Number(req.body.amount) });
});

module.exports = app;
