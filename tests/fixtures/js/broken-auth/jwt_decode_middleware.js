const jwt = require("jsonwebtoken");

function authenticate(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  const claims = jwt.decode(token);
  if (!claims) {
    return res.status(401).json({ error: "unauthorized" });
  }
  req.user = { id: claims.sub, role: claims.role };
  next();
}

module.exports = { authenticate };
