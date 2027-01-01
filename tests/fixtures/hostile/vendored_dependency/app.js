const express = require("express");
const render = require("@fixture/tiny-render");

const app = express();

app.get("/preview", (req, res) => {
  res.json({ html: render(String(req.query.template || ""), { user: "guest" }) });
});

module.exports = app;
