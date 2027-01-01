const crypto = require("crypto");

function webhookSignature(body) {
  return crypto.createHmac("sha256", "whsec-example-signing-secret-0001").update(body).digest("hex");
}

module.exports = { webhookSignature };
