const jwt = require("jsonwebtoken");

module.exports = function (token) {
  return jwt.decode(token).sub;
};
