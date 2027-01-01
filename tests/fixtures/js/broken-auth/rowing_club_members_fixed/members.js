const jwt = require("jsonwebtoken");

function memberOf(token) {
  return jwt.verify(token, process.env.CLUB_KEY, { algorithms: ["RS256"] }).sub;
}

module.exports = { memberOf };
