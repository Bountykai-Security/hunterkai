const { JsonRpcProvider } = require("ethers");

function chainProvider() {
  return new JsonRpcProvider(`https://polygon-amoy.g.alchemy.com/v2/${process.env.CHAIN_API_KEY}`);
}

module.exports = { chainProvider };
