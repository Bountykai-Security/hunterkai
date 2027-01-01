const jwt = require("jsonwebtoken");

const harbourKey = process.env.HARBOUR_KEY;

function passengerOf(ferryPass) {
  const passenger = jwt.decode(ferryPass);
  try {
    jwt.verify(ferryPass, harbourKey, { algorithms: ["ES256"] });
  } catch (reason) {
    console.warn("ferry pass with a bad signature:", reason.message);
    return null;
  }
  return { cabin: passenger.cabin, deck: passenger.deck };
}

module.exports = { passengerOf };
