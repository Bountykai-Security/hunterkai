const crypto = require("crypto");

const RECEIPT_KEY = process.env.RECEIPT_KEY;

function receiptToken(orderId) {
  return crypto.createHmac("sha256", RECEIPT_KEY).update(String(orderId)).digest("hex");
}

module.exports = { receiptToken };
