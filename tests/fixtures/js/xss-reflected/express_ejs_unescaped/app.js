const path = require("path");
const express = require("express");

const app = express();
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.get("/profile/preview", (req, res) => {
  res.render("profile", { bio: req.query.bio || "" });
});

module.exports = app;
