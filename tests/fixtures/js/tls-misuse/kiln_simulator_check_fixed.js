const https = require("node:https");
const { readFileSync } = require("node:fs");

/** Asks the simulator that a developer runs next to the monitor for its temperature. */
function simulatedTemperature(done) {
  const ca = readFileSync("simulator-ca.pem");
  const request = https.request({ hostname: "localhost", port: 9443, path: "/kiln", ca }, done);
  request.end();
}

module.exports = { simulatedTemperature };
