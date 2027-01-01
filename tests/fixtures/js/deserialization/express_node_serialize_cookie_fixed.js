const cookieParser = require("cookie-parser");
const express = require("express");

const app = express();
app.use(cookieParser());

app.get("/preferences", (req, res) => {
  const encoded = req.cookies.prefs || "";
  const prefs = encoded ? JSON.parse(Buffer.from(encoded, "base64").toString("utf8")) : {};
  res.json({ theme: prefs.theme || "light" });
});

module.exports = app;
