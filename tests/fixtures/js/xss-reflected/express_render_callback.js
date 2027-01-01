const express = require("express");

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/receipts/preview", (req, res) => {
  res.render("receipt", { ...req.body }, (err, html) => {
    if (err) {
      return res.status(500).end();
    }
    res.send(html + `<p class="note">${req.query.note}</p>`);
  });
});

module.exports = app;
