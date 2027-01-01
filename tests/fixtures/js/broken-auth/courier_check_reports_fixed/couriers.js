const jwt = require("jsonwebtoken");
const { onChecked } = require("./audit");

const courierKey = process.env.COURIER_KEY;

function couriersOnly(req, res, next) {
  jwt.verify(req.token, courierKey, (problem, claims) => {
    onChecked(problem, claims);
    if (problem) {
      return res.status(401).json({ error: "sign in first" });
    }
    req.courier = claims.sub;
    return next();
  });
}

module.exports = { couriersOnly };
