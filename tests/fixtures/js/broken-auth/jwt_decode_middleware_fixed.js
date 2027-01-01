const jwt = require("jsonwebtoken");

function authenticate(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer /, "");
  let claims;
  try {
    claims = jwt.verify(token, process.env.JWT_PUBLIC_KEY, { algorithms: ["RS256"] });
  } catch {
    return res.status(401).json({ error: "unauthorized" });
  }
  req.user = { id: claims.sub, role: claims.role };
  next();
}

module.exports = { authenticate };
