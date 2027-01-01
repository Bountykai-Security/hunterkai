const crypto = require("crypto");
const path = require("path");
const express = require("express");
const multer = require("multer");

const storage = multer.diskStorage({
  destination: path.join(__dirname, "public", "uploads"),
  filename: (req, file, cb) => cb(null, crypto.randomUUID() + (file.mimetype === "image/png" ? ".png" : ".jpg")),
});
const upload = multer({ storage });
const app = express();
app.use(express.static(path.join(__dirname, "public")));

app.post("/avatars", upload.single("avatar"), (req, res) => {
  res.status(201).json({ url: `/uploads/${req.file.filename}` });
});

module.exports = app;
