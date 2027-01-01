const https = require("https");
const axios = require("axios");

const client = axios.create({
  baseURL: "https://inventory.internal.example/api",
  httpsAgent: new https.Agent({ rejectUnauthorized: false }),
  timeout: 5000,
});

async function fetchStock(sku) {
  const response = await client.get(`/stock/${encodeURIComponent(sku)}`);
  return response.data;
}

module.exports = { fetchStock };
