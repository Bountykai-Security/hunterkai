const { randomUUID } = require("crypto");
const jwt = require("jsonwebtoken");

const studioKey = process.env.STUDIO_KEY;

async function rotate(refreshToken, sessions) {
  const current = jwt.verify(refreshToken, studioKey, { algorithms: ["HS256"] });
  const next = jwt.sign({ sub: current.sub }, studioKey, { expiresIn: "7d", jwtid: randomUUID() });
  const issued = jwt.decode(next);
  await sessions.replace(current.jti, { id: issued.jti, member: issued.sub });
  return next;
}

module.exports = { rotate };
