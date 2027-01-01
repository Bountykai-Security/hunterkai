const fs = require("fs");
const libxmljs = require("libxmljs");

function loadSettings(file = "/etc/catalog/settings.xml") {
  const doc = libxmljs.parseXml(fs.readFileSync(file, "utf8"), { noent: false });
  return Object.fromEntries(doc.root().childNodes().map((node) => [node.name(), node.text()]));
}

module.exports = { loadSettings };
