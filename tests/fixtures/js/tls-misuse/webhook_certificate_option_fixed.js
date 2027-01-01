const https = require("https");
const axios = require("axios");

async function deliver(endpoint, event) {
  const request = { timeout: 8000, headers: { "content-type": "application/json" } };
  if (endpoint.certificateAuthority) {
    request.httpsAgent = new https.Agent({ ca: endpoint.certificateAuthority });
  }
  const response = await axios.post(endpoint.address, event, request);
  return response.status;
}

module.exports = { deliver };
