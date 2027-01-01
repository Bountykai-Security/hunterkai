const { Agent, fetch } = require("undici");

const dispatcher = new Agent({ connect: { rejectUnauthorized: false } });

async function fetchRates() {
  const response = await fetch("https://rates.internal.example/v1/latest", { dispatcher });
  return response.json();
}

module.exports = { fetchRates };
