const jwt = require("jsonwebtoken");

function fetchToken(req) {
  const header = req.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7) : null;
}

function curatorOnly(req, res, next) {
  const token = fetchToken(req);
  if (!token) {
    return res.status(401).json({ error: "sign in first" });
  }
  req.curator = jwt.decode(token).sub;
  return next();
}

module.exports = { curatorOnly };
