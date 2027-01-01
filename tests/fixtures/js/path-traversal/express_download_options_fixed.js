const express = require("express");
const path = require("path");

const app = express();
const DOWNLOADS_DIR = "/srv/portal/downloads";

app.get("/downloads", (req, res) => {
  const options = { attachment: true };
  const defaults = { attachment: true };
  options.file = req.query.file;
  options["file"] = path.basename(String(options.file));
  defaults.file = "summary.txt";
  if (!options.file) {
    res.sendFile(path.join(DOWNLOADS_DIR, defaults.file));
    return;
  }
  res.sendFile(path.join(DOWNLOADS_DIR, options.file));
});

app.listen(3000);
