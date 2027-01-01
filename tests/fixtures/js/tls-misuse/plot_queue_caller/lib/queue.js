const https = require("https");

function openQueue(address, acceptAnyCertificate = false) {
  const agent = acceptAnyCertificate
    ? new https.Agent({ rejectUnauthorized: false })
    : new https.Agent({ keepAlive: true });
  return { address, agent };
}

module.exports = { openQueue };
