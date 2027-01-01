const https = require("https");
const axios = require("axios");

const TRACKER = "https://tracker.parcels.example/v3/parcels";

async function parcels(skipCertificateCheck = false) {
  const agent = skipCertificateCheck
    ? new https.Agent({ rejectUnauthorized: false })
    : new https.Agent({ keepAlive: true });
  const answer = await axios.get(TRACKER, { httpsAgent: agent, timeout: 5000 });
  return answer.data;
}

module.exports = { parcels };
