const jwt = require("jsonwebtoken");

const curatorKey = process.env.CURATOR_KEY;

function fetchToken(req) {
  const header = req.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7) : null;
}

function curatorOnly(req, res, next) {
  const token = fetchToken(req);
  try {
    req.curator = jwt.verify(token, curatorKey, { algorithms: ["ES256"] }).sub;
  } catch (reason) {
    return res.status(401).json({ error: "sign in first" });
  }
  return next();
}

module.exports = { curatorOnly };
