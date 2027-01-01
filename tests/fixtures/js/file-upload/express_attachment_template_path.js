const express = require("express");
const fileUpload = require("express-fileupload");
const path = require("path");

const PUBLIC_DIR = path.join(__dirname, "public");
const app = express();
app.use(fileUpload());
app.use(express.static(PUBLIC_DIR));

app.post("/attachments", async (req, res) => {
  const upload = req.files.attachment;
  await upload.mv(`${PUBLIC_DIR}/attachments/${path.basename(upload.name)}`);
  res.sendStatus(201);
});

module.exports = app;
