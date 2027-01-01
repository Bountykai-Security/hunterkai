const crypto = require("crypto");

async function sumOfWords(words) {
  return crypto.createHash("sha1").update(words).digest("hex");
}

async function resetTokenMatches(resetToken, storedDigest) {
  const digest = await sumOfWords(resetToken);
  return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(storedDigest));
}

module.exports = { resetTokenMatches };
