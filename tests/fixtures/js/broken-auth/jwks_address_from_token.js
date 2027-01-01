const jwt = require("jsonwebtoken");
const jwksClient = require("jwks-rsa");

async function readBadge(badge) {
  const { header, payload } = jwt.decode(badge, { complete: true });
  const keys = jwksClient({ jwksUri: `${payload.iss}/keys.json` });
  const key = await keys.getSigningKey(header.kid);
  return jwt.verify(badge, key.getPublicKey(), { algorithms: ["RS256"] });
}

module.exports = { readBadge };
