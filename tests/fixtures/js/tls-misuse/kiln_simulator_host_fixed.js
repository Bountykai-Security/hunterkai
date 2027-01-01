const https = require("node:https");
const { readFileSync } = require("node:fs");

/** Asks the simulator, on this computer unless it runs elsewhere, for its temperature. */
function simulatedTemperature(done) {
  const ca = readFileSync("simulator-ca.pem");
  const request = https.request({ hostname: process.env.KILN_SIMULATOR || "localhost", port: 9443, path: "/kiln", ca }, done);
  request.end();
}

module.exports = { simulatedTemperature };
