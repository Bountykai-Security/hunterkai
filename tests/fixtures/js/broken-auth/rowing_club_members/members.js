const jwt = require("jsonwebtoken");

function memberOf(token) {
  return jwt.decode(token).sub;
}

module.exports = { memberOf };
