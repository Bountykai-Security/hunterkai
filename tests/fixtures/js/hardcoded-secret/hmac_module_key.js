const crypto = require("crypto");

const RECEIPT_KEY = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAt3mQz8Rk2Lw9VfJp\nXc4Hn7Yq1Ue6Ta0Sb5Wd8Gm3Kj2Lp9Qr4Ns7Mv1Bx6Zc3Fy8Hu5Ji2Ko7Lw4Pe9Qa1\nwIDAQABAkBq7R2s9Tv4Ux1Wy3Za5Bc7De9Fg2Hi4Jk6Lm8No0Pq2Rs4Tu6Vw8Xy0Za\n-----END PRIVATE KEY-----";

function receiptToken(orderId) {
  return crypto.createHmac("sha256", RECEIPT_KEY).update(String(orderId)).digest("hex");
}

module.exports = { receiptToken };
