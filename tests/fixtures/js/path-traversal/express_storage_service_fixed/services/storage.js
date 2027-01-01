const fs = require("fs/promises");
const path = require("path");

const STORAGE_ROOT = "/srv/app/storage";

async function readUserFile(name) {
  return fs.readFile(path.join(STORAGE_ROOT, path.basename(String(name))), "utf8");
}

module.exports = { readUserFile };
