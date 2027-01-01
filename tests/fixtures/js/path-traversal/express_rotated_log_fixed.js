const express = require("express");
const fs = require("fs");
const path = require("path");

const LOG_DIR = "/var/log/shop";
const app = express();

app.get("/admin/logs", (req, res) => {
  const rotation = Math.min(7, Math.max(0, Math.floor(req.query.rotation || 0)));
  const text = fs.readFileSync(path.join(LOG_DIR, `app.log.${rotation}`), "utf8");
  res.type("text/plain").send(text.slice(-4096));
});

app.listen(3000);
