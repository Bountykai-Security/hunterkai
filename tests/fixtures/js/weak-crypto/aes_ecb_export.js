const crypto = require("crypto");

function encryptExport(key, plaintext) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]).toString("base64");
}

module.exports = { encryptExport };
