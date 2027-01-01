const fs = require("fs/promises");
const path = require("path");

const PUBLIC_MEDIA = path.join(__dirname, "..", "public", "media");

async function saveMedia(buffer, originalName) {
  const name = path.basename(originalName);
  await fs.writeFile(path.join(PUBLIC_MEDIA, name), buffer);
  return `/media/${name}`;
}

module.exports = { saveMedia };
