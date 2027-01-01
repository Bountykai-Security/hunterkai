const { JsonRpcProvider } = require("ethers");

function chainProvider() {
  return new JsonRpcProvider("https://polygon-amoy.g.alchemy.com/v2/Zt4Kq8Wm1Rx6Vb3Nc9Ld2Hs7Pf5Ja0Ye");
}

module.exports = { chainProvider };
