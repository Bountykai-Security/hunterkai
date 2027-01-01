const express = require("express");
const path = require("path");

const app = express();
const EXPORT_DIR = "/srv/reports/exports";

class ExportJob {
  constructor(name) {
    this.name = name;
    if (name.startsWith("draft-")) {
      this.name = name.slice(6);
    }
    this.name = path.basename(this.name);
  }

  path() {
    return path.join(EXPORT_DIR, this.name);
  }
}

app.get("/exports", (req, res) => {
  const name = req.query.name;
  res.sendFile(new ExportJob(name).path());
});

app.listen(3000);
