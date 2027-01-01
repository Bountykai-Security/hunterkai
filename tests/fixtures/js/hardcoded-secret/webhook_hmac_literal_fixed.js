const crypto = require("crypto");

function webhookSignature(body) {
  return crypto.createHmac("sha256", process.env.WEBHOOK_SIGNING_SECRET).update(body).digest("hex");
}

module.exports = { webhookSignature };
