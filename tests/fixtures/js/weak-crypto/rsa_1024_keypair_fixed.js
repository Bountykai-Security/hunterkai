const { generateKeyPairSync } = require("crypto");

function newSigningKeyPair() {
  return generateKeyPairSync("rsa", { modulusLength: 3072, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
}

module.exports = { newSigningKeyPair };
