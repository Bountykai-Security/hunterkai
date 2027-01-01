const fs = require("fs");
const https = require("https");
const axios = require("axios");

const TRACKER = "https://tracker.parcels.example/v3/parcels";

async function parcels() {
  const agent = new https.Agent({ ca: fs.readFileSync(process.env.TRACKER_CA) });
  const answer = await axios.get(TRACKER, { httpsAgent: agent, timeout: 5000 });
  return answer.data;
}

module.exports = { parcels };
