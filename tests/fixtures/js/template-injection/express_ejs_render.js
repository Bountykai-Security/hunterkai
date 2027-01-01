const ejs = require("ejs");
const express = require("express");

const app = express();
app.use(express.json());

app.post("/emails/preview", (req, res) => {
  const html = ejs.render(req.body.template, { customer: { name: "Sample Customer" } });
  res.json({ html });
});

module.exports = app;
