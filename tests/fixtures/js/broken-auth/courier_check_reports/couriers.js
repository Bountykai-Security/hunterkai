const jwt = require("jsonwebtoken");
const { onChecked } = require("./audit");

const courierKey = process.env.COURIER_KEY;

function couriersOnly(req, res, next) {
  jwt.verify(req.token, courierKey, onChecked);
  const claims = jwt.decode(req.token);
  req.courier = claims.sub;
  next();
}

module.exports = { couriersOnly };
