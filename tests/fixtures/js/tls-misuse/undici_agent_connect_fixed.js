const fs = require("fs");
const { Agent, fetch } = require("undici");

const dispatcher = new Agent({ connect: { ca: fs.readFileSync("/etc/ssl/certs/internal-ca.pem") } });

async function fetchRates() {
  const response = await fetch("https://rates.internal.example/v1/latest", { dispatcher });
  return response.json();
}

module.exports = { fetchRates };
