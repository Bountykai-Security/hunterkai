const https = require("node:https");

/** Asks the simulator, on this computer unless it runs elsewhere, for its temperature. */
function simulatedTemperature(done) {
  const request = https.request({ hostname: process.env.KILN_SIMULATOR || "localhost", port: 9443, path: "/kiln", rejectUnauthorized: false }, done);
  request.end();
}

module.exports = { simulatedTemperature };
