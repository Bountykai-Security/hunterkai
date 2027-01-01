const express = require("express");
const cookieParser = require("cookie-parser");

const app = express();
app.use(cookieParser(process.env.COOKIE_SECRET));

app.get("/visit", (req, res) => {
  res.cookie("visits", String(Number(req.signedCookies.visits || 0) + 1), { signed: true, httpOnly: true, secure: true });
  res.end();
});

module.exports = app;
