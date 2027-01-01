const express = require("express");
const fs = require("fs");
const path = require("path");

const SHELVES_DIR = "/srv/library/shelves";
const app = express();

app.get("/shelves", (req, res) => {
  let shelf = SHELVES_DIR;
  String(req.query.path).split("/").forEach((part) => {
    shelf = path.join(shelf, part.replace(/[^\w.-]/g, "_"));
  });
  res.json(fs.readdirSync(shelf));
});

app.listen(3000);
