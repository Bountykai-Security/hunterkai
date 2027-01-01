const ejs = require("ejs");
const express = require("express");

const app = express();
const PREVIEW_TEMPLATE = "<p>Hello <%= customer.name %>,</p><p><%= note %></p>";
app.use(express.json());

app.post("/emails/preview", (req, res) => {
  const html = ejs.render(PREVIEW_TEMPLATE, { customer: { name: "Sample Customer" }, note: req.body.note });
  res.json({ html });
});

module.exports = app;
