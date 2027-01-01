const jwt = require("jsonwebtoken");
const jwksClient = require("jwks-rsa");

async function readBadge(badge) {
  const { header } = jwt.decode(badge, { complete: true });
  const keys = jwksClient({ jwksUri: process.env.BADGE_KEYS_ADDRESS });
  const key = await keys.getSigningKey(header.kid);
  return jwt.verify(badge, key.getPublicKey(), { algorithms: ["RS256"] });
}

module.exports = { readBadge };
