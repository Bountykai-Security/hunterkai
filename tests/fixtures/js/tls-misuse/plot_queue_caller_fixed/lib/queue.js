const https = require("https");

function openQueue(address, certificates) {
  const agent = certificates
    ? new https.Agent({ ca: certificates })
    : new https.Agent({ keepAlive: true });
  return { address, agent };
}

module.exports = { openQueue };
