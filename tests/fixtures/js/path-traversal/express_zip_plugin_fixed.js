const fs = require("fs");
const path = require("path");
const AdmZip = require("adm-zip");
const express = require("express");
const multer = require("multer");

const upload = multer({ storage: multer.memoryStorage() });
const app = express();
const PLUGIN_DIR = path.join(__dirname, "plugins");

app.post("/plugins", upload.single("bundle"), (req, res) => {
  const zip = new AdmZip(req.file.buffer);
  for (const entry of zip.getEntries()) {
    if (!entry.isDirectory) {
      fs.writeFileSync(path.join(PLUGIN_DIR, path.basename(entry.entryName)), entry.getData());
    }
  }
  res.json({ installed: true });
});

module.exports = app;
