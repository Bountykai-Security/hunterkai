const jwt = require("jsonwebtoken");

function minutesAboard(ride) {
  const stub = jwt.decode(ride.pass);
  return Math.round(Date.now() / 60000 - (stub ? stub.iat / 60 : 0));
}

function deckBoard(rides) {
  return rides.map((ride) => ({ seat: ride.seat, minutes: minutesAboard(ride) }));
}

module.exports = { deckBoard };
