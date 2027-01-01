const cookieParser = require("cookie-parser");
const express = require("express");
const serialize = require("node-serialize");

const app = express();
app.use(cookieParser());

app.get("/preferences", (req, res) => {
  const encoded = req.cookies.prefs || "";
  const prefs = encoded ? serialize.unserialize(Buffer.from(encoded, "base64").toString("utf8")) : {};
  res.json({ theme: prefs.theme || "light" });
});

module.exports = app;
