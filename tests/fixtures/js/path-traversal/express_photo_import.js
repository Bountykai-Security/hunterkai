const fs = require("fs");
const path = require("path");
const express = require("express");
const multer = require("multer");

const upload = multer({ storage: multer.memoryStorage(), preservePath: true });
const app = express();
const PHOTOS = "/srv/photos";

app.post("/photos", upload.array("photos"), (req, res) => {
  for (const photo of req.files) {
    fs.writeFileSync(path.join(PHOTOS, photo.originalname), photo.buffer);
  }
  res.status(201).json({ count: req.files.length });
});

module.exports = app;
