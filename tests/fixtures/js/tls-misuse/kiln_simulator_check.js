const https = require("node:https");

/** Asks the simulator that a developer runs next to the monitor for its temperature. */
function simulatedTemperature(done) {
  const request = https.request({ hostname: "localhost", port: 9443, path: "/kiln", rejectUnauthorized: false }, done);
  request.end();
}

module.exports = { simulatedTemperature };
