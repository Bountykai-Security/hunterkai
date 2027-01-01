const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const multer = require("multer");

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, `/srv/intake/${req.body.ward}`),
  filename: (req, file, cb) => cb(null, crypto.randomUUID()),
});
const upload = multer({ storage });
const app = express();

app.post("/scans", upload.single("scan"), (req, res) => {
  if (req.file.size > 5_000_000) {
    fs.unlinkSync(req.file.path);
    return res.status(413).end();
  }
  res.status(201).json({ id: req.file.filename });
});

module.exports = app;
