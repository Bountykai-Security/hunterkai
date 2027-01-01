const fs = require("fs");
const express = require("express");
const multer = require("multer");

const upload = multer({ dest: "/srv/intake" });
const app = express();

app.post("/scans", upload.single("scan"), (req, res) => {
  if (req.file.size > 5_000_000) {
    fs.unlinkSync(req.file.path);
    return res.status(413).end();
  }
  res.status(201).json({ id: req.file.filename });
});

module.exports = app;
