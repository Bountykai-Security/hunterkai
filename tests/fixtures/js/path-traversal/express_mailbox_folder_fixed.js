const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(express.json());
const MAIL_DIR = "/srv/mail/folders";

class Mailbox {
  constructor(parts) {
    this.parts = parts;
    this.folder = "inbox";
    for (const part of parts) {
      this.folder = path.basename(part);
    }
  }

  path() {
    return path.join(MAIL_DIR, this.folder);
  }
}

app.post("/messages", (req, res) => {
  const mailbox = new Mailbox(req.body.parts);
  res.json(fs.readdirSync(mailbox.path()));
});

app.listen(3000);
