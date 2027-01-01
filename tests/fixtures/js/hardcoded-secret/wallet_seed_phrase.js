const { Wallet } = require("ethers");

const recoveryWords = "orbit candle meadow walnut ripple frost lantern copper harbor velvet thistle quarry";

function treasuryWallet(provider) {
  return Wallet.fromPhrase(recoveryWords, provider);
}

module.exports = { treasuryWallet };
