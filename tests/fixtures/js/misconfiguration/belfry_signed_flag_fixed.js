const cookieParser = require("cookie-parser");
const express = require("express");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser(process.env.BELFRY_SEAL));

app.post("/ringers/enter", (req, res) => {
  if (req.body.phrase !== process.env.BELFRY_PHRASE) {
    return res.sendStatus(403);
  }
  res.cookie("ringer_auth", "yes", { signed: true, httpOnly: true, secure: true });
  return res.json({ tower: "open" });
});

app.get("/ringers/bells", (req, res) => {
  if (req.signedCookies.ringer_auth !== "yes") {
    return res.sendStatus(403);
  }
  return res.json({ bells: ["tenor", "treble"] });
});

module.exports = app;
