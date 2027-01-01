const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(express.json());
const CACHE_DIR = "/srv/gallery/cache";

class ThumbnailRefresh {
  constructor(source) {
    this.source = source;
    this.source = path.basename(this.source);
    this.dropCached();
  }

  dropCached() {
    fs.unlinkSync(path.join(CACHE_DIR, this.source));
  }
}

app.post("/thumbnails/refresh", (req, res) => {
  new ThumbnailRefresh(req.body.image);
  res.sendStatus(204);
});

app.listen(3000);
