const express = require("express");
const multer = require("multer");
const { saveMedia } = require("../services/media");

const upload = multer({ storage: multer.memoryStorage() });
const router = express.Router();

router.post("/media", upload.single("file"), async (req, res) => {
  const url = await saveMedia(req.file.buffer, req.file.originalname);
  res.status(201).json({ url });
});

module.exports = router;
