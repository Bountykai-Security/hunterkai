const jwt = require("jsonwebtoken");

module.exports = function (token) {
  return jwt.verify(token, process.env.CHOIR_KEY, { algorithms: ["RS256"] }).sub;
};
