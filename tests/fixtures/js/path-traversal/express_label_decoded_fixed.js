const express = require("express");
const path = require("path");

const LABELS_DIR = "/srv/warehouse/labels";
const app = express();

app.get("/labels", (req, res) => {
  const label = decodeURIComponent(req.query.label).replace(/[\/\\:]/g, "");
  res.sendFile(path.join(LABELS_DIR, label));
});

app.listen(3000);
