const express = require("express");
const fs = require("fs");
const path = require("path");

const ATTACHMENTS_DIR = "/srv/helpdesk/attachments";
const UNSAFE = /[^\w./-]+/g;
const app = express();

app.get("/attachments", (req, res) => {
  const name = String(req.query.name).replace(UNSAFE, "_");
  fs.createReadStream(path.resolve(ATTACHMENTS_DIR, name)).pipe(res);
});

app.listen(3000);
