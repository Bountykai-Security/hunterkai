const express = require("express");
const fs = require("fs");
const path = require("path");

const IMAGE_DIR = "/srv/media/images";
const IMAGE_FORMATS = ["png", "jpg", "webp"];
const app = express();

app.get("/images/:id", (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  const requested = String(req.query.format || "png");
  const format = IMAGE_FORMATS.includes(requested) ? requested : "png";
  const file = path.join(IMAGE_DIR, `${id}.${format}`);
  res.type(format).send(fs.readFileSync(file));
});

app.get("/thumbnails/:id", (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  const size = String(req.query.size || "small");
  if (!["small", "large"].includes(size)) {
    return res.status(400).end();
  }
  res.send(fs.readFileSync(path.join(IMAGE_DIR, `${id}-${size}.png`)));
});

app.listen(3000);
