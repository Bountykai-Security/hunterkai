const express = require("express");

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/receipts/preview", (req, res) => {
  res.render("receipt", { ...req.body, note: req.query.note }, (err, html) => {
    if (err) {
      return res.status(500).end();
    }
    res.send(html.slice(0, 200));
  });
});

module.exports = app;
