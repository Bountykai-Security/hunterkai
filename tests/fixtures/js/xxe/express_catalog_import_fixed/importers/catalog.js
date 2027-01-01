const libxmljs = require("libxmljs");

const PARSE_OPTIONS = { noent: false, nonet: true };

function parseCatalog(xml) {
  const doc = libxmljs.parseXml(xml, PARSE_OPTIONS);
  return doc.find("//product").map((node) => node.attr("sku").value());
}

module.exports = { parseCatalog };
