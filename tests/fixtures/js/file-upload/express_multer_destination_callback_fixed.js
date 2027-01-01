const crypto = require("crypto");
const path = require("path");
const express = require("express");
const multer = require("multer");

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, path.join(__dirname, "public", "avatars")),
  filename: (req, file, cb) => cb(null, crypto.randomUUID() + (file.mimetype === "image/png" ? ".png" : ".jpg")),
});
const upload = multer({ storage });
const app = express();
app.use(express.static(path.join(__dirname, "public")));

app.post("/avatars", upload.single("avatar"), (req, res) => {
  res.status(201).json({ url: `/avatars/${req.file.filename}` });
});

module.exports = app;
