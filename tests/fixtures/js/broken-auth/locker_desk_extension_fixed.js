const jwt = require("jsonwebtoken");
const { Desk } = require("./desk");

class LockerDesk extends Desk {
  async extend(accessToken, lockerNumber) {
    const { sub } = jwt.verify(accessToken, this.key, { algorithms: ["RS256"] });
    return this.renew(sub, lockerNumber);
  }
}

module.exports = { LockerDesk };
