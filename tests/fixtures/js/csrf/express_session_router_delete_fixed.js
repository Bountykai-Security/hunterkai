const express = require("express");
const session = require("express-session");

const app = express();
const router = express.Router();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true, sameSite: "strict" } }));

function requireUser(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).end();
  }
  next();
}

router.delete("/api/keys/:id", requireUser, (req, res) => {
  res.json({ revoked: Number(req.params.id) });
});

app.use(router);
module.exports = app;
