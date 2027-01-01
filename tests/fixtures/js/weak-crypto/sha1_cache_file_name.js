const crypto = require("crypto");
const fs = require("fs/promises");
const path = require("path");

const CACHE_DIR = "/var/lib/previews";

async function sumOfWords(words) {
  return crypto.createHash("sha1").update(words).digest("hex");
}

async function loadPreview(profile) {
  const fileName = await sumOfWords(profile.displayLabel);
  return fs.readFile(path.join(CACHE_DIR, `${fileName}.png`));
}

module.exports = { loadPreview };
